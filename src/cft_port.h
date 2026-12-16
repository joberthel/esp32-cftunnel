/* Platform glue: logging and a millisecond clock. */
#pragma once

#include <stdint.h>

#ifdef ESP_PLATFORM
#include "esp_log.h"
#include "esp_timer.h"
#define CFT_LOGE(fmt, ...) ESP_LOGE("cftunnel", fmt, ##__VA_ARGS__)
#define CFT_LOGW(fmt, ...) ESP_LOGW("cftunnel", fmt, ##__VA_ARGS__)
#define CFT_LOGI(fmt, ...) ESP_LOGI("cftunnel", fmt, ##__VA_ARGS__)
#define CFT_LOGD(fmt, ...) ESP_LOGD("cftunnel", fmt, ##__VA_ARGS__)
static inline uint32_t cft_now_ms(void) { return (uint32_t)(esp_timer_get_time() / 1000); }
#else
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#define CFT_LOG_(lvl, fmt, ...) fprintf(stderr, "[cftunnel] %s " fmt "\n", lvl, ##__VA_ARGS__)
#define CFT_LOGE(fmt, ...) CFT_LOG_("E", fmt, ##__VA_ARGS__)
#define CFT_LOGW(fmt, ...) CFT_LOG_("W", fmt, ##__VA_ARGS__)
#define CFT_LOGI(fmt, ...) CFT_LOG_("I", fmt, ##__VA_ARGS__)
#define CFT_LOGD(fmt, ...) do { if (getenv("CFT_DEBUG")) CFT_LOG_("D", fmt, ##__VA_ARGS__); } while (0)
static inline uint32_t cft_now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)((uint64_t)ts.tv_sec * 1000u + (uint64_t)(ts.tv_nsec / 1000000));
}
#endif

/* Global lock for the few cross-thread operations (deferred responses): tiny critical sections only, no malloc inside. */
void cft_lock(void);
void cft_unlock(void);
