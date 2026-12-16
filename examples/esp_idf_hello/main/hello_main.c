/*
 * ESP-IDF example: serve a small page through a Cloudflare Tunnel.
 *
 * Network comes from protocol_examples_common (Wi-Fi on hardware, openeth in
 * QEMU). The tunnel runs in its own task and reconnects with backoff. Heap and
 * stack numbers are logged so the footprint can be measured.
 */
#include <inttypes.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_netif.h"
#include "esp_system.h"
#include "esp_timer.h"
#if CONFIG_EXAMPLE_CONNECT_WIFI
#include "esp_wifi.h"
#endif
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "nvs_flash.h"
#include "protocol_examples_common.h"

#include "cftunnel.h"

static const char *TAG = "cft_example";

static cft_tunnel_t *g_tunnel;
static unsigned g_hits;
static uint32_t g_heap_before_connect;
static TaskHandle_t g_tunnel_task;
static SemaphoreHandle_t g_tunnel_task_mu;
static atomic_int g_slow_active;
#define SLOW_MAX_CONCURRENT 4

static void log_heap(const char *when) {
    ESP_LOGI(TAG, "heap %-18s free=%" PRIu32 " min_ever=%" PRIu32 " largest_block=%u", when, esp_get_free_heap_size(),
             esp_get_minimum_free_heap_size(), (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT));
}

/* /big: 256 KB generated on demand (cft_res_stream): never more than one chunk in RAM. */
typedef struct {
    size_t pos, total;
} gen_t;

static int gen_read(void *ctx, uint8_t *buf, size_t len) {
    gen_t *g = ctx;
    size_t n = g->total - g->pos < len ? g->total - g->pos : len;
    for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)('a' + (g->pos + i) % 26);
    g->pos += n;
    return (int)n; /* 0 = end of body */
}

static void gen_cleanup(void *ctx) { free(ctx); }

/* /slow: the handler returns at once; a one-shot esp_timer completes the response 20 s later.
 * Any task may call cft_deferred_complete(); the tunnel task sends it on its next poll tick. */
typedef struct {
    esp_timer_handle_t timer;
    cft_deferred_t *d;
} slow_t;

static void slow_done(void *arg) {
    slow_t *sl = arg;
    cft_deferred_t *d = sl->d;
    esp_timer_delete(sl->timer); /* one-shot timer, already expired: one timer per request, deleted here */
    free(sl);
    cft_res_print(cft_deferred_response(d), "slow answer after 20 s\n");
    cft_deferred_complete(d); /* a task context (esp_timer task), not an ISR */
    atomic_fetch_sub(&g_slow_active, 1);
}

static void html_escape(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    size_t o = 0;
    for (const char *p = src ? src : ""; *p && o + 1 < dst_sz; p++) {
        const char *rep = NULL;
        switch (*p) {
        case '&': rep = "&amp;"; break;
        case '<': rep = "&lt;"; break;
        case '>': rep = "&gt;"; break;
        case '"': rep = "&quot;"; break;
        case '\'': rep = "&#39;"; break;
        default: break;
        }
        if (rep) {
            size_t rl = strlen(rep);
            if (o + rl >= dst_sz) break;
            memcpy(dst + o, rep, rl);
            o += rl;
        } else {
            dst[o++] = *p;
        }
    }
    dst[o] = '\0';
}

static void handler(const cft_request_t *req, cft_response_t *res, void *user) {
    (void)user;
    const char *path = cft_req_path(req);
    char buf[768];

    if (strcmp(path, "/api/echo") == 0) {
        size_t len;
        const uint8_t *body = cft_req_body(req, &len);
        cft_res_header(res, "Content-Type", "application/octet-stream");
        cft_res_write(res, body, len);
        return;
    }
    if (strcmp(path, "/big") == 0) {
        gen_t *g = calloc(1, sizeof(*g));
        if (!g) {
            cft_res_status(res, 500);
            return;
        }
        g->total = 256 * 1024;
        cft_res_header(res, "Content-Type", "text/plain");
        cft_res_header(res, "Content-Length", "262144");
        if (cft_res_stream(res, gen_read, g) != 0) {
            free(g);
            cft_res_status(res, 500);
            return;
        }
        cft_res_stream_cleanup(res, gen_cleanup);
        return;
    }
    if (strcmp(path, "/slow") == 0) {
        if (atomic_fetch_add(&g_slow_active, 1) >= SLOW_MAX_CONCURRENT) {
            atomic_fetch_sub(&g_slow_active, 1);
            cft_res_status(res, 503);
            return;
        }
        cft_deferred_t *d = cft_res_defer(res);
        if (!d) {
            atomic_fetch_sub(&g_slow_active, 1);
            cft_res_status(res, 503);
            return;
        }
        slow_t *sl = calloc(1, sizeof(*sl));
        const esp_timer_create_args_t args = {.callback = slow_done, .arg = sl, .name = "slow"};
        if (sl) {
            sl->d = d;
            if (esp_timer_create(&args, &sl->timer) == ESP_OK) {
                if (esp_timer_start_once(sl->timer, 20 * 1000000) == ESP_OK) return;
                esp_timer_delete(sl->timer);
            }
            free(sl);
        }
        atomic_fetch_sub(&g_slow_active, 1);
        cft_deferred_complete(d); /* could not schedule: empty 200 */
        return;
    }
    if (strcmp(path, "/") != 0) {
        cft_res_status(res, 404);
        cft_res_header(res, "Content-Type", "text/plain; charset=utf-8");
        cft_res_print(res, "not found\n");
        return;
    }

    const char *ip = cft_req_header(req, "cf-connecting-ip");
    char host_esc[256], ip_esc[128];
    html_escape(host_esc, sizeof(host_esc), cft_req_host(req));
    html_escape(ip_esc, sizeof(ip_esc), ip ? ip : "?");
    snprintf(buf, sizeof(buf),
             "<!doctype html><meta charset=utf-8><title>cftunnel on ESP32</title>"
             "<style>body{font:16px system-ui;max-width:40em;margin:3em auto}</style>"
             "<h1>Hallo vom ESP32</h1>"
             "<p>Dieser Request kam ohne cloudflared durch den Tunnel.</p>"
             "<ul><li>Host: %s</li><li>Client-IP: %s</li><li>Freier Heap: %" PRIu32 " Bytes</li>"
             "<li>Minimum Heap: %" PRIu32 " Bytes</li><li>Aufrufe: %u</li></ul>",
             host_esc, ip_esc, esp_get_free_heap_size(), esp_get_minimum_free_heap_size(), ++g_hits);
    cft_res_header(res, "Content-Type", "text/html; charset=utf-8");
    cft_res_header(res, "Cache-Control", "no-store");
    cft_res_print(res, buf);
}

static void tunnel_task(void *arg) {
    (void)arg;
    cft_config_t cfg = {.token = CONFIG_CFT_EXAMPLE_TOKEN, .handler = handler};
    g_tunnel = cft_tunnel_new(&cfg);
    if (!g_tunnel) {
        ESP_LOGE(TAG, "cft_tunnel_new failed (empty or invalid CONFIG_CFT_EXAMPLE_TOKEN?)");
        if (g_tunnel_task_mu) xSemaphoreTake(g_tunnel_task_mu, portMAX_DELAY);
        g_tunnel_task = NULL;
        if (g_tunnel_task_mu) xSemaphoreGive(g_tunnel_task_mu);
        vTaskDelete(NULL);
        return;
    }
    log_heap("after tunnel_new");

    /* Reconnect policy:
     *  - errors: exponential backoff (1 s .. 60 s) with equal jitter (half fixed, half random, so devices that lost the edge together do not return together), at least the edge's retryAfter hint; reset after a run that lasted > 60 s
     *  - CFT_DRAINED (the edge asked us to move): a short delay with jitter, at most 5 of those per minute; beyond that
     *    it is treated like an error so a misbehaving edge cannot make us storm it. */
    uint32_t backoff_s = 1, drains = 0;
    int64_t window_start_us = esp_timer_get_time();
    for (;;) {
        g_heap_before_connect = esp_get_free_heap_size();
        log_heap("before connect");
        int64_t started_us = esp_timer_get_time();
        int rc = cft_tunnel_run(g_tunnel);
        log_heap("after run");
        ESP_LOGI(TAG, "tunnel task stack high water mark: %u bytes free",
                 (unsigned)uxTaskGetStackHighWaterMark(NULL) * (unsigned)sizeof(StackType_t));
        if (rc == 0) break; /* graceful stop */
        int64_t now_us = esp_timer_get_time();
        if (now_us - started_us > 60 * 1000000LL) backoff_s = 1;
        if (now_us - window_start_us >= 60 * 1000000LL) {
            window_start_us = now_us;
            drains = 0;
        }
        if (rc == CFT_DRAINED && drains < 5) {
            drains++;
            uint32_t wait_ms = 200 + esp_random() % 800;
            ESP_LOGI(TAG, "edge asked to reconnect, in %" PRIu32 " ms", wait_ms);
            vTaskDelay(pdMS_TO_TICKS(wait_ms));
            continue;
        }
        if (rc != CFT_DRAINED && !cft_tunnel_should_retry(g_tunnel)) {
            ESP_LOGE(TAG, "edge rejected the tunnel permanently (%d): check the token", rc);
            break;
        }

        /* Honor the edge's retryAfter hint, otherwise exponential backoff up to 60 s. */
        uint32_t wait_ms = cft_tunnel_retry_after_ms(g_tunnel);
        uint32_t half_ms = backoff_s * 500;
        uint32_t jittered_ms = half_ms + esp_random() % (half_ms + 1);
        if (wait_ms < jittered_ms) wait_ms = jittered_ms;
        ESP_LOGW(TAG, "tunnel ended (%d), reconnecting in %" PRIu32 " ms", rc, wait_ms);
        vTaskDelay(pdMS_TO_TICKS(wait_ms));
        backoff_s = backoff_s * 2 > 60 ? 60 : backoff_s * 2;
    }
    cft_tunnel_free(g_tunnel);
    if (g_tunnel_task_mu) xSemaphoreTake(g_tunnel_task_mu, portMAX_DELAY);
    g_tunnel_task = NULL; /* stats_task must not query a deleted task */
    if (g_tunnel_task_mu) xSemaphoreGive(g_tunnel_task_mu);
    vTaskDelete(NULL);
}

/* Periodic memory report once the tunnel is up (the "registered" log line comes from the library). */
static void stats_task(void *arg) {
    (void)arg;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(15000));
        log_heap("periodic");
        if (g_tunnel_task_mu) xSemaphoreTake(g_tunnel_task_mu, portMAX_DELAY);
        if (g_tunnel_task)
            ESP_LOGI(TAG, "tunnel task stack high water mark: %u bytes free",
                     (unsigned)uxTaskGetStackHighWaterMark(g_tunnel_task) * (unsigned)sizeof(StackType_t));
        if (g_tunnel_task_mu) xSemaphoreGive(g_tunnel_task_mu);
        ESP_LOGI(TAG, "heap used by connection: %" PRId32 " bytes (vs. before connect)",
                 (int32_t)g_heap_before_connect - (int32_t)esp_get_free_heap_size());
    }
}

void app_main(void) {
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(example_connect()); /* blocks until we have an IP */
#if CONFIG_EXAMPLE_CONNECT_WIFI && CONFIG_CFT_EXAMPLE_WIFI_NO_POWERSAVE
    /* Modem sleep wakes only at DTIM beacons: an incoming request can wait ~100 ms. */
    ESP_ERROR_CHECK(esp_wifi_set_ps(WIFI_PS_NONE));
#endif

    log_heap("network up");
    g_tunnel_task_mu = xSemaphoreCreateMutex();
    configASSERT(g_tunnel_task_mu != NULL);
    if (xTaskCreate(tunnel_task, "cftunnel", CONFIG_CFT_EXAMPLE_TASK_STACK, NULL, 5, &g_tunnel_task) != pdPASS) {
        ESP_LOGE(TAG, "xTaskCreate(tunnel_task) failed");
        return;
    }
    if (xTaskCreate(stats_task, "cft_stats", 3072, NULL, 1, NULL) != pdPASS) {
        ESP_LOGW(TAG, "xTaskCreate(stats_task) failed");
    }
}
