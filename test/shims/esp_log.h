#pragma once

#include <stdio.h>
#include <stdlib.h>

#define CFT_SHIM_LOG(lvl, tag, fmt, ...)                                    \
    do {                                                                    \
        if (getenv("CFT_DEBUG"))                                            \
            fprintf(stderr, "[%s] %s: " fmt "\n", lvl, tag, ##__VA_ARGS__); \
    } while (0)

#define ESP_LOGE(tag, fmt, ...) CFT_SHIM_LOG("E", tag, fmt, ##__VA_ARGS__)
#define ESP_LOGW(tag, fmt, ...) CFT_SHIM_LOG("W", tag, fmt, ##__VA_ARGS__)
#define ESP_LOGI(tag, fmt, ...) CFT_SHIM_LOG("I", tag, fmt, ##__VA_ARGS__)
#define ESP_LOGD(tag, fmt, ...) CFT_SHIM_LOG("D", tag, fmt, ##__VA_ARGS__)
