/* C++ wrapper over cftunnel.h, see include/CfTunnel.hpp (not CfTunnel.cpp: object names would collide with cftunnel.o on case-insensitive filesystems). */
#if defined(ESP_PLATFORM) || defined(CFT_CPP_HOST_TEST)

#include "CfTunnel.hpp"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <new>
#include <utility>

#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

static const char *TAG = "cftunnel.cpp";

struct CfTunnel::Route {
    char *method; /* NULL = any */
    char *path;
    Handler handler;
    Route *next;
};

const char *CfRequest::query() const {
    const char *p = strchr(path(), '?');
    return p ? p + 1 : "";
}

static char *dup(const char *s) {
    size_t n = strlen(s) + 1;
    char *d = (char *)malloc(n);
    if (d) memcpy(d, s, n);
    return d;
}

CfTunnel::CfTunnel() : lock_(xSemaphoreCreateMutex()), doneSem_(xSemaphoreCreateBinary()) {
    for (size_t i = 0; i < kMaxConns; ++i) {
        conns_[i].owner = this;
        conns_[i].index = (uint8_t)i;
    }
}

CfTunnel::~CfTunnel() {
    stop(true);
    freeRoutes();
    if (doneSem_) vSemaphoreDelete((SemaphoreHandle_t)doneSem_);
    if (lock_) vSemaphoreDelete((SemaphoreHandle_t)lock_);
}

bool CfTunnel::canModifyRoutesLocked() const {
    for (size_t i = 0; i < kMaxConns; ++i) {
        if (conns_[i].running || !conns_[i].taskDone) return false;
    }
    return true;
}

bool CfTunnel::allTasksDoneLocked() const {
    for (size_t i = 0; i < kMaxConns; ++i) {
        if (!conns_[i].taskDone) return false;
    }
    return true;
}

bool CfTunnel::addRoute(const char *method, const char *path, Handler handler) {
    if (!lock_ || !path || !handler) return false;
    SemaphoreHandle_t lock = (SemaphoreHandle_t)lock_;
    xSemaphoreTake(lock, portMAX_DELAY);
    if (!canModifyRoutesLocked()) {
        xSemaphoreGive(lock);
        return false;
    }
    Route *r = new (std::nothrow) Route{nullptr, nullptr, std::move(handler), nullptr};
    if (!r) {
        xSemaphoreGive(lock);
        return false;
    }
    r->path = dup(path);
    r->method = method ? dup(method) : nullptr;
    if (!r->path || (method && !r->method)) {
        xSemaphoreGive(lock);
        free(r->path);
        free(r->method);
        delete r;
        return false;
    }
    if (routesTail_) routesTail_->next = r;
    else routes_ = r;
    routesTail_ = r;
    xSemaphoreGive(lock);
    return true;
}

void CfTunnel::freeRoutes() {
    while (routes_) {
        Route *n = routes_->next;
        free(routes_->path);
        free(routes_->method);
        delete routes_;
        routes_ = n;
    }
    routesTail_ = nullptr;
}

bool CfTunnel::onNotFound(Handler handler) {
    if (!lock_) return false;
    Handler prev;
    SemaphoreHandle_t lock = (SemaphoreHandle_t)lock_;
    xSemaphoreTake(lock, portMAX_DELAY);
    if (!canModifyRoutesLocked()) {
        xSemaphoreGive(lock);
        return false;
    }
    prev = std::move(notFound_);
    notFound_ = std::move(handler);
    xSemaphoreGive(lock);
    return true;
}

void CfTunnel::dispatch(const cft_request_t *rawReq, cft_response_t *rawRes, void *user) {
    CfTunnel *self = static_cast<CfTunnel *>(user);
    CfRequest req(rawReq);
    CfResponse res(rawRes);
    const char *method = req.method();
    const char *path = req.path();
    size_t pathLen = strcspn(path, "?");
    for (Route *r = self->routes_; r; r = r->next) {
        if (strlen(r->path) != pathLen || strncmp(r->path, path, pathLen) != 0) continue;
        if (r->method && strcmp(r->method, method) != 0 && !(strcmp(r->method, "GET") == 0 && strcmp(method, "HEAD") == 0))
            continue;
        r->handler(req, res);
        return;
    }
    if (self->notFound_) {
        self->notFound_(req, res);
        return;
    }
    res.status(404);
    res.header("Content-Type", "text/plain; charset=utf-8");
    res.print("not found\n");
}

bool CfTunnel::begin(const char *token, uint32_t stackSize, unsigned priority, int core, uint8_t haConnections) {
    cft_config_t cfg = {};
    cfg.token = token;
    return begin(cfg, stackSize, priority, core, haConnections);
}

bool CfTunnel::begin(const cft_config_t &config, uint32_t stackSize, unsigned priority, int core,
                     uint8_t haConnections) {
    if (!lock_) lock_ = xSemaphoreCreateMutex();
    if (!doneSem_) doneSem_ = xSemaphoreCreateBinary();
    if (!lock_ || !doneSem_) {
        ESP_LOGE(TAG, "out of memory creating tunnel synchronization primitives");
        return false;
    }

    uint8_t n = haConnections < 1 ? 1 : (haConnections > kMaxConns ? (uint8_t)kMaxConns : haConnections);
    SemaphoreHandle_t lock = (SemaphoreHandle_t)lock_;
    SemaphoreHandle_t doneSem = (SemaphoreHandle_t)doneSem_;
    xSemaphoreTake(lock, portMAX_DELAY);
    for (size_t i = 0; i < kMaxConns; ++i) {
        if (conns_[i].tunnel || conns_[i].running || !conns_[i].taskDone) {
            xSemaphoreGive(lock);
            return false;
        }
    }

    uint8_t generatedId[16];
    const uint8_t *connectorId = config.connector_id;
    if (n > 1 && !connectorId) {
        esp_fill_random(generatedId, sizeof(generatedId));
        generatedId[6] = (uint8_t)((generatedId[6] & 0x0f) | 0x40); /* UUIDv4 version */
        generatedId[8] = (uint8_t)((generatedId[8] & 0x3f) | 0x80); /* UUIDv4 variant */
        connectorId = generatedId;
    }

    cft_tunnel_t *tunnels[kMaxConns] = {};
    for (uint8_t i = 0; i < n; ++i) {
        cft_config_t cfg = config;
        cfg.handler = dispatch;
        cfg.user = this;
        if (n > 1) {
            cfg.conn_index = i;
            cfg.connector_id = connectorId;
        }
        tunnels[i] = cft_tunnel_new(&cfg);
        if (!tunnels[i]) {
            xSemaphoreGive(lock);
            ESP_LOGE(TAG, "cft_tunnel_new failed for conn %u (invalid token or out of memory)", (unsigned)i);
            for (uint8_t j = 0; j < i; ++j) cft_tunnel_free(tunnels[j]);
            return false;
        }
    }

    gen_++;
    xSemaphoreTake(doneSem, 0); /* clear any leftover completion signal from an earlier run */
    for (uint8_t i = 0; i < n; ++i) {
        conns_[i].owner = this;
        conns_[i].index = i;
        conns_[i].tunnel = tunnels[i];
        conns_[i].task = nullptr;
        conns_[i].running = true;
        conns_[i].taskDone = false;
    }

    uint8_t started = 0;
    for (uint8_t i = 0; i < n; ++i) {
        char taskName[16];
        if (n == 1) snprintf(taskName, sizeof(taskName), "cftunnel");
        else snprintf(taskName, sizeof(taskName), "cftunnel%u", (unsigned)i);

        TaskHandle_t h = nullptr;
        BaseType_t ok = core < 0
                            ? xTaskCreate(taskMain, taskName, stackSize, &conns_[i], priority, &h)
                            : xTaskCreatePinnedToCore(taskMain, taskName, stackSize, &conns_[i], priority, &h, core);
        if (ok != pdPASS) {
            for (uint8_t j = started; j < n; ++j) {
                conns_[j].tunnel = nullptr;
                conns_[j].task = nullptr;
                conns_[j].running = false;
                conns_[j].taskDone = true;
            }
            xSemaphoreGive(lock);
            ESP_LOGE(TAG, "cannot create tunnel task %u", (unsigned)i);
            for (uint8_t j = started; j < n; ++j) cft_tunnel_free(tunnels[j]);
            if (started > 0) stop(true);
            return false;
        }
        conns_[i].task = h;
        started++;
    }

    xSemaphoreGive(lock);
    return true;
}

bool CfTunnel::stop(bool waitForever) {
    if (!lock_ || !doneSem_) return true;
    SemaphoreHandle_t lock = (SemaphoreHandle_t)lock_;
    SemaphoreHandle_t doneSem = (SemaphoreHandle_t)doneSem_;

    xSemaphoreTake(lock, portMAX_DELAY);
    bool allDone = allTasksDoneLocked();
    bool anyTunnel = false;
    for (size_t i = 0; i < kMaxConns; ++i) {
        if (conns_[i].tunnel) {
            anyTunnel = true;
            break;
        }
    }
    if (allDone && !anyTunnel) {
        xSemaphoreGive(lock);
        return true;
    }

    TaskHandle_t selfTask = xTaskGetCurrentTaskHandle();
    bool inTunnelTask = false;
    for (size_t i = 0; i < kMaxConns; ++i) {
        if (conns_[i].task && (TaskHandle_t)conns_[i].task == selfTask) {
            inTunnelTask = true;
        }
        if (conns_[i].tunnel) {
            cft_tunnel_stop(conns_[i].tunnel); /* latched, also during a backoff sleep */
            if (conns_[i].task && (TaskHandle_t)conns_[i].task != selfTask) {
                xTaskNotifyGive((TaskHandle_t)conns_[i].task);
            }
        }
    }
    if (inTunnelTask) {
        xSemaphoreGive(lock);
        return false;
    }
    if (allDone) {
        xSemaphoreGive(lock);
        return true;
    }
    uint32_t targetGen = gen_;
    xSemaphoreGive(lock);

    const TickType_t totalTicks = pdMS_TO_TICKS(10000);
    TickType_t startTick = xTaskGetTickCount();
    for (;;) {
        TickType_t waitTicks = portMAX_DELAY;
        if (!waitForever) {
            TickType_t elapsed = xTaskGetTickCount() - startTick;
            waitTicks = elapsed >= totalTicks ? 0 : totalTicks - elapsed;
        }
        BaseType_t got = xSemaphoreTake(doneSem, waitTicks);
        xSemaphoreTake(lock, portMAX_DELAY);
        bool doneNow = allTasksDoneLocked();
        bool finished = doneNow || gen_ != targetGen;
        if (got == pdTRUE && doneNow) xSemaphoreGive(doneSem); /* pass signal to any concurrent end() waiter */
        xSemaphoreGive(lock);
        if (finished) return true;
        if (!waitForever && (got == pdFALSE || waitTicks == 0)) return false;
    }
}

bool CfTunnel::end() {
    return stop(false);
}

bool CfTunnel::running() const {
    if (!lock_) return false;
    SemaphoreHandle_t lock = (SemaphoreHandle_t)lock_;
    xSemaphoreTake(lock, portMAX_DELAY);
    bool r = false;
    for (size_t i = 0; i < kMaxConns; ++i) {
        if (conns_[i].running) {
            r = true;
            break;
        }
    }
    xSemaphoreGive(lock);
    return r;
}

uint32_t CfTunnel::stackFree() const {
    if (!lock_) return 0;
    SemaphoreHandle_t lock = (SemaphoreHandle_t)lock_;
    xSemaphoreTake(lock, portMAX_DELAY);
    uint32_t minBytes = 0;
    for (size_t i = 0; i < kMaxConns; ++i) {
        if (conns_[i].running && conns_[i].task) {
            uint32_t bytes =
                (uint32_t)uxTaskGetStackHighWaterMark((TaskHandle_t)conns_[i].task) * (uint32_t)sizeof(StackType_t);
            if (bytes > 0 && (minBytes == 0 || bytes < minBytes)) {
                minBytes = bytes;
            }
        }
    }
    xSemaphoreGive(lock);
    return minBytes;
}

cft_tunnel_t *CfTunnel::raw(size_t index) {
    if (index >= kMaxConns || !lock_) return nullptr;
    SemaphoreHandle_t lock = (SemaphoreHandle_t)lock_;
    xSemaphoreTake(lock, portMAX_DELAY);
    cft_tunnel_t *t = conns_[index].tunnel;
    xSemaphoreGive(lock);
    return t;
}

void CfTunnel::taskMain(void *arg) {
    ConnSlot *slot = static_cast<ConnSlot *>(arg);
    CfTunnel *self = slot->owner;
    self->loop(*slot);

    SemaphoreHandle_t lock = (SemaphoreHandle_t)self->lock_;
    SemaphoreHandle_t doneSem = (SemaphoreHandle_t)self->doneSem_;

    /* Detach tunnel under lock_ before freeing it so end() never calls cft_tunnel_stop() on a freed tunnel. */
    xSemaphoreTake(lock, portMAX_DELAY);
    cft_tunnel_t *t = slot->tunnel;
    slot->tunnel = nullptr;
    slot->running = false;
    xSemaphoreGive(lock);

    /* Free outside lock_: drain_gone() may run stream cleanup callbacks. */
    cft_tunnel_free(t);

    /* Clear task and signal completion under lock_; stop() waits on doneSem and takes lock_ before
     * ~CfTunnel() deletes lock_/doneSem_, so *self is never touched after xSemaphoreGive(lock). */
    xSemaphoreTake(lock, portMAX_DELAY);
    slot->task = nullptr;
    slot->taskDone = true;
    xSemaphoreGive(doneSem);
    xSemaphoreGive(lock);

    vTaskDelete(nullptr);
}

/* Reconnect policy (same as examples/esp_idf_hello):
 *  - errors: exponential backoff 1 s .. 60 s with equal jitter (half fixed, half random), at least the edge's
 *    retry-after hint; reset to 1 s after a run that lasted more than 60 s
 *  - CFT_DRAINED: short delay with jitter, at most 5 per minute; beyond that it counts as an error
 *  - fatal rejection (revoked token, deleted tunnel): stop */
void CfTunnel::loop(ConnSlot &slot) {
    xSemaphoreTake((SemaphoreHandle_t)lock_, portMAX_DELAY);
    cft_tunnel_t *t = slot.tunnel;
    uint8_t idx = slot.index;
    (void)idx;
    xSemaphoreGive((SemaphoreHandle_t)lock_);

    uint32_t backoffS = 1, drains = 0;
    int64_t windowStartUs = esp_timer_get_time();
    for (;;) {
        int64_t startedUs = esp_timer_get_time();
        int rc = cft_tunnel_run(t);
        if (rc == 0) break; /* end() */
        int64_t nowUs = esp_timer_get_time();
        if (nowUs - startedUs > 60 * 1000000LL) backoffS = 1;
        if (nowUs - windowStartUs >= 60 * 1000000LL) {
            windowStartUs = nowUs;
            drains = 0;
        }
        uint32_t waitMs;
        if (rc == CFT_DRAINED && drains < 5) {
            drains++;
            waitMs = 200 + esp_random() % 800;
            ESP_LOGI(TAG, "conn %u: edge asked to reconnect, in %u ms", (unsigned)idx, (unsigned)waitMs);
        } else {
            if (rc != CFT_DRAINED && !cft_tunnel_should_retry(t)) {
                ESP_LOGE(TAG, "conn %u: edge rejected the tunnel permanently (%d): check the token", (unsigned)idx, rc);
                break;
            }
            waitMs = cft_tunnel_retry_after_ms(t);
            uint32_t halfMs = backoffS * 500;
            uint32_t jitteredMs = halfMs + esp_random() % (halfMs + 1);
            if (waitMs < jitteredMs) waitMs = jitteredMs;
            ESP_LOGW(TAG, "conn %u: tunnel ended (%d), reconnecting in %u ms", (unsigned)idx, rc, (unsigned)waitMs);
            backoffS = backoffS * 2 > 60 ? 60 : backoffS * 2;
        }
        /* A notification from end() cuts the sleep; the latched stop makes the next run return 0 at once. */
        ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(waitMs));
    }
}

#endif /* ESP_PLATFORM || CFT_CPP_HOST_TEST */
