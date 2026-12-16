#define _POSIX_C_SOURCE 200809L

#include "cft_port.h"
#include "cft_shim_ctrl.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include <errno.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

struct cft_shim_sem {
    bool is_mutex;
    pthread_mutex_t mu;
    pthread_cond_t cond;
    int count;
};

struct cft_shim_task {
    TaskFunction_t fn;
    void *arg;
    pthread_mutex_t mu;
    pthread_cond_t cond;
    uint32_t notify_count;
};

static pthread_mutex_t g_ctrl_mu = PTHREAD_MUTEX_INITIALIZER;
static int g_fail_task_create_on = 0;
static int g_task_create_count = 0;
static bool g_fixed_random_enabled = false;
static uint32_t g_fixed_random_val = 0;
static bool g_fake_time_enabled = false;
static int64_t g_fake_time_us = 0;
static cft_shim_notify_hook_fn g_notify_hook = NULL;
static void *g_notify_hook_ctx = NULL;

static _Thread_local struct cft_shim_task *tls_current_task = NULL;

static void add_ms_to_realtime(struct timespec *ts, TickType_t ms) {
    clock_gettime(CLOCK_REALTIME, ts);
    ts->tv_sec += (time_t)(ms / 1000);
    ts->tv_nsec += (long)(ms % 1000) * 1000000L;
    if (ts->tv_nsec >= 1000000000L) {
        ts->tv_sec += 1;
        ts->tv_nsec -= 1000000000L;
    }
}

void cft_shim_reset(void) {
    pthread_mutex_lock(&g_ctrl_mu);
    g_fail_task_create_on = 0;
    g_task_create_count = 0;
    g_fixed_random_enabled = false;
    g_fixed_random_val = 0;
    g_fake_time_enabled = false;
    g_fake_time_us = 0;
    g_notify_hook = NULL;
    g_notify_hook_ctx = NULL;
    pthread_mutex_unlock(&g_ctrl_mu);
}

void cft_shim_fail_task_create_on_call(int call_index_1based) {
    pthread_mutex_lock(&g_ctrl_mu);
    g_fail_task_create_on = call_index_1based;
    g_task_create_count = 0;
    pthread_mutex_unlock(&g_ctrl_mu);
}

void cft_shim_set_fixed_random(bool enabled, uint32_t val) {
    pthread_mutex_lock(&g_ctrl_mu);
    g_fixed_random_enabled = enabled;
    g_fixed_random_val = val;
    pthread_mutex_unlock(&g_ctrl_mu);
}

void cft_shim_set_fake_time_us(bool enabled, int64_t now_us) {
    pthread_mutex_lock(&g_ctrl_mu);
    g_fake_time_enabled = enabled;
    g_fake_time_us = now_us;
    pthread_mutex_unlock(&g_ctrl_mu);
}

void cft_shim_advance_time_us(int64_t delta_us) {
    pthread_mutex_lock(&g_ctrl_mu);
    g_fake_time_us += delta_us;
    pthread_mutex_unlock(&g_ctrl_mu);
}

void cft_shim_set_notify_hook(cft_shim_notify_hook_fn fn, void *ctx) {
    pthread_mutex_lock(&g_ctrl_mu);
    g_notify_hook = fn;
    g_notify_hook_ctx = ctx;
    pthread_mutex_unlock(&g_ctrl_mu);
}

SemaphoreHandle_t xSemaphoreCreateMutex(void) {
    struct cft_shim_sem *s = (struct cft_shim_sem *)calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->is_mutex = true;
    pthread_mutex_init(&s->mu, NULL);
    pthread_cond_init(&s->cond, NULL);
    return s;
}

SemaphoreHandle_t xSemaphoreCreateBinary(void) {
    struct cft_shim_sem *s = (struct cft_shim_sem *)calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->is_mutex = false;
    s->count = 0;
    pthread_mutex_init(&s->mu, NULL);
    pthread_cond_init(&s->cond, NULL);
    return s;
}

void vSemaphoreDelete(SemaphoreHandle_t sem) {
    if (!sem) return;
    pthread_cond_destroy(&sem->cond);
    pthread_mutex_destroy(&sem->mu);
    free(sem);
}

BaseType_t xSemaphoreTake(SemaphoreHandle_t sem, TickType_t wait_ticks) {
    if (!sem) return pdFALSE;
    if (sem->is_mutex) {
        if (wait_ticks == 0) {
            return pthread_mutex_trylock(&sem->mu) == 0 ? pdTRUE : pdFALSE;
        }
        pthread_mutex_lock(&sem->mu);
        return pdTRUE;
    }

    pthread_mutex_lock(&sem->mu);
    if (sem->count > 0) {
        sem->count = 0;
        pthread_mutex_unlock(&sem->mu);
        return pdTRUE;
    }
    if (wait_ticks == 0) {
        pthread_mutex_unlock(&sem->mu);
        return pdFALSE;
    }
    if (wait_ticks == portMAX_DELAY) {
        while (sem->count == 0) {
            pthread_cond_wait(&sem->cond, &sem->mu);
        }
        sem->count = 0;
        pthread_mutex_unlock(&sem->mu);
        return pdTRUE;
    }
    struct timespec deadline;
    add_ms_to_realtime(&deadline, wait_ticks);
    while (sem->count == 0) {
        int rc = pthread_cond_timedwait(&sem->cond, &sem->mu, &deadline);
        if (rc == ETIMEDOUT) break;
    }
    BaseType_t ok = sem->count > 0 ? pdTRUE : pdFALSE;
    if (ok == pdTRUE) sem->count = 0;
    pthread_mutex_unlock(&sem->mu);
    return ok;
}

BaseType_t xSemaphoreGive(SemaphoreHandle_t sem) {
    if (!sem) return pdFALSE;
    if (sem->is_mutex) {
        pthread_mutex_unlock(&sem->mu);
        return pdTRUE;
    }
    pthread_mutex_lock(&sem->mu);
    sem->count = 1;
    pthread_cond_signal(&sem->cond);
    pthread_mutex_unlock(&sem->mu);
    return pdTRUE;
}

static void *task_trampoline(void *p) {
    struct cft_shim_task *t = (struct cft_shim_task *)p;
    pthread_detach(pthread_self());
    tls_current_task = t;
    t->fn(t->arg);
    return NULL;
}

BaseType_t xTaskCreate(TaskFunction_t fn, const char *name, uint32_t stack_depth, void *arg,
                       UBaseType_t priority, TaskHandle_t *out_handle) {
    (void)name;
    (void)stack_depth;
    (void)priority;
    if (!fn) return pdFAIL;

    pthread_mutex_lock(&g_ctrl_mu);
    g_task_create_count++;
    bool should_fail = (g_fail_task_create_on > 0 && g_task_create_count == g_fail_task_create_on);
    pthread_mutex_unlock(&g_ctrl_mu);
    if (should_fail) return pdFAIL;

    struct cft_shim_task *t = (struct cft_shim_task *)calloc(1, sizeof(*t));
    if (!t) return pdFAIL;
    t->fn = fn;
    t->arg = arg;
    pthread_mutex_init(&t->mu, NULL);
    pthread_cond_init(&t->cond, NULL);

    if (out_handle) *out_handle = t;

    pthread_t th;
    if (pthread_create(&th, NULL, task_trampoline, t) != 0) {
        if (out_handle) *out_handle = NULL;
        pthread_cond_destroy(&t->cond);
        pthread_mutex_destroy(&t->mu);
        free(t);
        return pdFAIL;
    }
    return pdPASS;
}

BaseType_t xTaskCreatePinnedToCore(TaskFunction_t fn, const char *name, uint32_t stack_depth, void *arg,
                                   UBaseType_t priority, TaskHandle_t *out_handle, BaseType_t core) {
    (void)core;
    return xTaskCreate(fn, name, stack_depth, arg, priority, out_handle);
}

void vTaskDelete(TaskHandle_t task) {
    struct cft_shim_task *t = task ? task : tls_current_task;
    if (!t) return;
    if (t == tls_current_task) tls_current_task = NULL;
    pthread_cond_destroy(&t->cond);
    pthread_mutex_destroy(&t->mu);
    free(t);
}

TaskHandle_t xTaskGetCurrentTaskHandle(void) {
    return tls_current_task;
}

TickType_t xTaskGetTickCount(void) {
    pthread_mutex_lock(&g_ctrl_mu);
    bool fake = g_fake_time_enabled;
    int64_t fake_us = g_fake_time_us;
    pthread_mutex_unlock(&g_ctrl_mu);
    if (fake) return (TickType_t)(fake_us / 1000);
    return (TickType_t)cft_now_ms();
}

BaseType_t xTaskNotifyGive(TaskHandle_t task) {
    if (!task) return pdFALSE;
    pthread_mutex_lock(&task->mu);
    task->notify_count++;
    pthread_cond_signal(&task->cond);
    pthread_mutex_unlock(&task->mu);
    return pdTRUE;
}

uint32_t ulTaskNotifyTake(BaseType_t clear_on_exit, TickType_t wait_ticks) {
    pthread_mutex_lock(&g_ctrl_mu);
    cft_shim_notify_hook_fn hook = g_notify_hook;
    void *hook_ctx = g_notify_hook_ctx;
    pthread_mutex_unlock(&g_ctrl_mu);

    if (hook && hook((uint32_t)wait_ticks, hook_ctx)) {
        return 0;
    }

    struct cft_shim_task *t = tls_current_task;
    if (!t) return 0;

    pthread_mutex_lock(&t->mu);
    if (t->notify_count == 0 && wait_ticks > 0) {
        if (wait_ticks == portMAX_DELAY) {
            while (t->notify_count == 0) {
                pthread_cond_wait(&t->cond, &t->mu);
            }
        } else {
            struct timespec deadline;
            add_ms_to_realtime(&deadline, wait_ticks);
            while (t->notify_count == 0) {
                int rc = pthread_cond_timedwait(&t->cond, &t->mu, &deadline);
                if (rc == ETIMEDOUT) break;
            }
        }
    }
    uint32_t val = t->notify_count;
    if (clear_on_exit == pdTRUE) {
        t->notify_count = 0;
    } else if (val > 0) {
        t->notify_count--;
    }
    pthread_mutex_unlock(&t->mu);
    return val;
}

UBaseType_t uxTaskGetStackHighWaterMark(TaskHandle_t task) {
    (void)task;
    return 4096;
}

int64_t esp_timer_get_time(void) {
    pthread_mutex_lock(&g_ctrl_mu);
    bool fake = g_fake_time_enabled;
    int64_t fake_us = g_fake_time_us;
    pthread_mutex_unlock(&g_ctrl_mu);
    if (fake) return fake_us;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)(ts.tv_nsec / 1000);
}

uint32_t esp_random(void) {
    pthread_mutex_lock(&g_ctrl_mu);
    bool fixed = g_fixed_random_enabled;
    uint32_t val = g_fixed_random_val;
    pthread_mutex_unlock(&g_ctrl_mu);
    if (fixed) return val;
    return (uint32_t)rand();
}

void esp_fill_random(void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    for (size_t i = 0; i < len; ++i) {
        p[i] = (uint8_t)(esp_random() & 0xffu);
    }
}
