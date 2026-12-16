#include "cft_port.h"

#ifdef ESP_PLATFORM
#include <sys/lock.h>
static _lock_t g_lock;
void cft_lock(void) { _lock_acquire(&g_lock); }
void cft_unlock(void) { _lock_release(&g_lock); }
#else
#include <pthread.h>
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
void cft_lock(void) { pthread_mutex_lock(&g_lock); }
void cft_unlock(void) { pthread_mutex_unlock(&g_lock); }
#endif
