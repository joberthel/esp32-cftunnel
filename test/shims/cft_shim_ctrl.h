#pragma once

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef bool (*cft_shim_notify_hook_fn)(uint32_t wait_ms, void *ctx);

void cft_shim_reset(void);
void cft_shim_fail_task_create_on_call(int call_index_1based); /* 0 = never fail */
void cft_shim_set_fixed_random(bool enabled, uint32_t val);
void cft_shim_set_fake_time_us(bool enabled, int64_t now_us);
void cft_shim_advance_time_us(int64_t delta_us);
void cft_shim_set_notify_hook(cft_shim_notify_hook_fn fn, void *ctx);

#ifdef __cplusplus
}
#endif
