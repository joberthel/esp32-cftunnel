/*
 * cft_proxy - local HTTP/1.1 reverse-proxy handler for cftunnel.
 *
 * Exposes any local HTTP/1.1 server (e.g. esp_http_server on ESP32 or a local
 * service on 127.0.0.1:<port>) through a Cloudflare Tunnel without blocking
 * the tunnel event loop.
 *
 * Usage:
 *   cft_proxy_config_t proxy = { .port = 8080 };
 *   cft_config_t cfg = {
 *       .token = token,
 *       .handler = cft_proxy_handler,
 *       .user = &proxy,
 *   };
 */
#pragma once

#include <stdint.h>

#include "cftunnel.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    const char *host;       /* upstream host; NULL defaults to "127.0.0.1" */
    uint16_t port;          /* upstream TCP port (required, non-zero) */
    uint32_t timeout_ms;    /* connect, send, header-read, and stream-idle timeout; 0 defaults to 10000 */
    uint32_t worker_stack;  /* ESP32 FreeRTOS worker task stack in bytes; 0 defaults to 6144 */
    uint8_t max_concurrent; /* max concurrent upstream worker tasks/threads (process-global across all cft_proxy_handler instances); 0 defaults to 4 (excess requests get 503) */
} cft_proxy_config_t;

/*
 * Tunnel request handler (cft_handler_fn) that proxies incoming requests to the
 * HTTP/1.1 server described by `user` (const cft_proxy_config_t *).
 *
 * Uses cft_res_defer() and runs upstream I/O in a detached worker thread/task,
 * then streams the response body back over a non-blocking socket via
 * cft_res_stream().
 */
void cft_proxy_handler(const cft_request_t *req, cft_response_t *res, void *user);

/*
 * Return the number of currently active proxy worker tasks/threads
 * (process-global across all cft_proxy_handler instances).
 */
uint32_t cft_proxy_active_workers(void);

#ifdef __cplusplus
}
#endif
