/*
 * ESP-IDF through PlatformIO: Wi-Fi + a tunnel with three routes (C API).
 *   /          small HTML page with the free heap
 *   /api/echo  echoes the request body
 *   /big       256 KiB streamed from a generator
 * Wi-Fi credentials and the tunnel token come from the environment at build time (secrets_from_env.py).
 * The reconnect loop is the one from examples/esp_idf_hello.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_random.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"
#include "nvs_flash.h"

#include "cftunnel.h"

#if !defined(CFT_WIFI_SSID) || !defined(CFT_WIFI_PASS) || !defined(CFT_TOKEN)
#error "Set the environment variables CFT_WIFI_SSID, CFT_WIFI_PASS and CFT_TOKEN (non-empty) before building: see platformio.ini"
#endif

static const char *TAG = "cft_pio";
static EventGroupHandle_t s_wifi_events;
#define GOT_IP_BIT BIT0
static unsigned s_hits;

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
    if (strcmp(path, "/") != 0) {
        cft_res_status(res, 404);
        cft_res_header(res, "Content-Type", "text/plain; charset=utf-8");
        cft_res_print(res, "not found\n");
        return;
    }
    char host_esc[192];
    html_escape(host_esc, sizeof(host_esc), cft_req_host(req));
    char buf[512];
    snprintf(buf, sizeof(buf),
             "<!doctype html><meta charset=utf-8><title>cftunnel on ESP-IDF</title>"
             "<h1>Hello from ESP-IDF (PlatformIO)</h1><ul><li>Host: %s</li><li>Free heap: %" PRIu32 " bytes</li>"
             "<li>Min free heap: %" PRIu32 " bytes</li><li>Hits: %u</li></ul>",
             host_esc, esp_get_free_heap_size(), esp_get_minimum_free_heap_size(), ++s_hits);
    cft_res_header(res, "Content-Type", "text/html; charset=utf-8");
    cft_res_header(res, "Cache-Control", "no-store");
    cft_res_print(res, buf);
}

static void tunnel_task(void *arg) {
    (void)arg;
    cft_config_t cfg = {.token = CFT_TOKEN, .handler = handler};
    cft_tunnel_t *tunnel = cft_tunnel_new(&cfg);
    if (!tunnel) {
        ESP_LOGE(TAG, "cft_tunnel_new failed (invalid token?)");
        vTaskDelete(NULL);
        return;
    }

    /* Reconnect policy:
     *  - errors: exponential backoff (1 s .. 60 s) with equal jitter, at least the edge's retryAfter hint;
     *    reset after a run that lasted > 60 s
     *  - CFT_DRAINED (the edge asked us to move): a short delay with jitter, at most 5 of those per minute;
     *    beyond that it is treated like an error so a misbehaving edge cannot make us storm it. */
    uint32_t backoff_s = 1, drains = 0;
    int64_t window_start_us = esp_timer_get_time();
    for (;;) {
        int64_t started_us = esp_timer_get_time();
        int rc = cft_tunnel_run(tunnel);
        ESP_LOGI(TAG, "run ended (%d), heap free=%" PRIu32 ", task stack free=%u bytes", rc, esp_get_free_heap_size(),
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
        if (rc != CFT_DRAINED && !cft_tunnel_should_retry(tunnel)) {
            ESP_LOGE(TAG, "edge rejected the tunnel permanently (%d): check the token", rc);
            break;
        }
        uint32_t wait_ms = cft_tunnel_retry_after_ms(tunnel);
        uint32_t half_ms = backoff_s * 500;
        uint32_t jittered_ms = half_ms + esp_random() % (half_ms + 1);
        if (wait_ms < jittered_ms) wait_ms = jittered_ms;
        ESP_LOGW(TAG, "reconnecting in %" PRIu32 " ms", wait_ms);
        vTaskDelay(pdMS_TO_TICKS(wait_ms));
        backoff_s = backoff_s * 2 > 60 ? 60 : backoff_s * 2;
    }
    cft_tunnel_free(tunnel);
    vTaskDelete(NULL);
}

static void wifi_event(void *arg, esp_event_base_t base, int32_t id, void *data) {
    (void)arg;
    (void)data;
    if (base == WIFI_EVENT && id == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (base == WIFI_EVENT && id == WIFI_EVENT_STA_DISCONNECTED) {
        xEventGroupClearBits(s_wifi_events, GOT_IP_BIT);
        esp_wifi_connect(); /* retry forever: a router reboot must not leave the device offline */
    } else if (base == IP_EVENT && id == IP_EVENT_STA_GOT_IP) {
        xEventGroupSetBits(s_wifi_events, GOT_IP_BIT);
    }
}

static void wifi_start(void) {
    s_wifi_events = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();
    wifi_init_config_t init = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&init));
    ESP_ERROR_CHECK(esp_event_handler_register(WIFI_EVENT, ESP_EVENT_ANY_ID, wifi_event, NULL));
    ESP_ERROR_CHECK(esp_event_handler_register(IP_EVENT, IP_EVENT_STA_GOT_IP, wifi_event, NULL));
    wifi_config_t wc = {0};
    strlcpy((char *)wc.sta.ssid, CFT_WIFI_SSID, sizeof(wc.sta.ssid));
    strlcpy((char *)wc.sta.password, CFT_WIFI_PASS, sizeof(wc.sta.password));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &wc));
    ESP_ERROR_CHECK(esp_wifi_start());
    xEventGroupWaitBits(s_wifi_events, GOT_IP_BIT, pdFALSE, pdTRUE, portMAX_DELAY);
    ESP_LOGI(TAG, "Wi-Fi up");
}

void app_main(void) {
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        err = nvs_flash_init();
    }
    ESP_ERROR_CHECK(err);
    wifi_start();
    if (xTaskCreate(tunnel_task, "cftunnel", 10240, NULL, 5, NULL) != pdPASS) {
        ESP_LOGE(TAG, "xTaskCreate(tunnel_task) failed");
    }
}
