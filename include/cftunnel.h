/*
 * cftunnel - a tiny Cloudflare Tunnel connector for microcontrollers.
 *
 * Speaks cloudflared's HTTP/2 edge protocol directly (TLS via mbedTLS,
 * HTTP/2 via nghttp2, a few hand-encoded Cap'n Proto RPC messages), so an
 * ESP32 can serve HTTP requests for a tunnel hostname without a gateway.
 *
 * Unofficial: the edge protocol is not a public API and may change.
 *
 * Threading: cft_tunnel_run() runs the whole event loop in the calling task.
 * Handlers, stream read callbacks and stream cleanup callbacks run in that
 * task (one documented exception: cft_deferred_complete() after cft_tunnel_free(),
 * see there). The only calls that are safe from other tasks/threads are
 * cft_tunnel_stop(), the cft_deferred_*() functions, and cft_ws_send()/cft_ws_close()/cft_ws_ref()/cft_ws_unref().
 * None of them may be called from an ISR (they take a lock that is a FreeRTOS mutex on
 * ESP-IDF, and cft_deferred_complete()/cft_deferred_response()/cft_ws_send() may allocate or
 * free memory); signal handlers may call cft_tunnel_stop() only.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Return codes. cft_tunnel_run() returns 0, CFT_DRAINED or a negative CFT_ERR_*. */
enum {
    CFT_OK = 0,
    CFT_DRAINED = 1,        /* run(): the registered edge connection ended with GOAWAY(NO_ERROR) or a close that followed it;
                               reconnect after a short delay (not a failure). Callers should still rate-limit: see examples */
    CFT_ERR_CONNECT = -1,   /* DNS/TCP connect failed or timed out */
    CFT_ERR_TLS = -2,       /* TLS setup/handshake/certificate failure */
    CFT_ERR_PROTOCOL = -3,  /* HTTP/2 or RPC protocol error */
    CFT_ERR_REGISTER = -4,  /* the edge rejected the registration, retrying may work (see retry_after) */
    CFT_ERR_CLOSED = -5,    /* the edge closed the connection, or sent GOAWAY with an error code / before registration */
    CFT_ERR_NOMEM = -6,
    CFT_ERR_ARG = -7,       /* invalid argument (also: bad response header) */
    CFT_ERR_GONE = -8,      /* cft_deferred_complete(): the visitor's stream is already closed */
    CFT_ERR_TIMEOUT = -9,   /* nothing received for idle_timeout_ms, a send stalled for send_timeout_ms, or the edge
                               did not complete the registration within register_timeout_ms */
    CFT_ERR_FATAL = -10,    /* the edge rejected the registration and says do not retry (revoked token, deleted tunnel) */
};

typedef struct cft_tunnel cft_tunnel_t;
typedef struct cft_request cft_request_t;
typedef struct cft_response cft_response_t;
typedef struct cft_deferred cft_deferred_t;
typedef struct cft_ws cft_ws_t;

/*
 * Called once per complete request (body buffered). Fill in `res` and return,
 * or call cft_res_defer(res) to answer later.
 *
 * The handler runs inside the event loop: while it runs, nothing is read from
 * or written to the edge. The edge drops a connection that does not answer its
 * PINGs for ~15 s (and cftunnel logs a warning for handlers over 2 s), so keep
 * synchronous handlers well under 5 s and use cft_res_defer() / cft_res_stream()
 * for anything slow. Stack: the handler runs on top of the TLS/HTTP/2 call
 * chain, so budget about 2-4 KB of the tunnel task's stack for it.
 */
typedef void (*cft_handler_fn)(const cft_request_t *req, cft_response_t *res, void *user);

typedef void *(*cft_req_body_begin_fn)(const cft_request_t *req, void *user);
typedef int (*cft_req_body_chunk_fn)(void *body_ctx, const uint8_t *data, size_t len);
typedef void (*cft_req_body_cleanup_fn)(void *body_ctx);

typedef void *(*cft_ws_open_fn)(cft_ws_t *ws, const cft_request_t *req, cft_response_t *res, void *user);
typedef void (*cft_ws_data_fn)(cft_ws_t *ws, void *ws_ctx, const uint8_t *data, size_t len);
typedef void (*cft_ws_close_fn)(cft_ws_t *ws, void *ws_ctx);

typedef struct {
    /* Tunnel token from the dashboard ("cloudflared tunnel run --token <this>"). */
    const char *token;

    /* Optional overrides (0/NULL = default, ESP-IDF: Kconfig). Strings are copied. */
    const char *edge_host;       /* default "region1.v2.argotunnel.com", with failover: when NULL, the tunnel alternates
                                  * between region1 and region2.v2.argotunnel.com like cloudflared: a run that fails
                                  * to connect or ends with an error makes the next cft_tunnel_run() use the other
                                  * region; a clean end (stop, CFT_DRAINED) stays. An explicit host is never switched. */
    uint16_t edge_port;          /* default 7844 */
    uint8_t conn_index;          /* 0..3, distinct per parallel connection */
    const uint8_t *connector_id; /* 16 bytes, stable per device; NULL = random per run */
    const char *client_version;  /* reported to the edge */
    const char *client_arch;
    size_t max_request_body;     /* default 16 KiB; larger bodies get 413 */
    uint32_t max_streams;        /* concurrent HTTP/2 streams, default 8 */

    uint32_t idle_timeout_ms;      /* reconnect if nothing arrived from the edge this long; default 15000 */
    uint32_t handshake_timeout_ms; /* TCP connect + TLS handshake deadline; default 15000 */
    uint32_t send_timeout_ms;      /* SO_SNDTIMEO; a stalled peer ends the run with CFT_ERR_TIMEOUT; default 10000 */
    uint32_t drain_timeout_ms;     /* after GOAWAY: max wait for in-flight requests; default 30000 */
    uint32_t register_timeout_ms;  /* from TLS up to a successful registration; else CFT_ERR_TIMEOUT; default 15000 */
    uint32_t send_budget_bytes;    /* max bytes written to the edge per event-loop iteration, then incoming data is
                                      served before more is sent (keeps PING acks flowing during big streams); default 16384 */

    cft_handler_fn handler;
    void *user;

    cft_req_body_begin_fn req_body_begin;     /* Optional: called when HTTP request headers finish (and !END_STREAM). Return non-NULL body_ctx to stream the body chunks instead of buffering (bypasses max_request_body/413). Return NULL to use normal buffering. */
    cft_req_body_chunk_fn req_body_chunk;     /* Called per DATA chunk when body_ctx != NULL. Return 0 to continue, < 0 to abort and reset the stream. */
    cft_req_body_cleanup_fn req_body_cleanup; /* Optional: called once in stream_free() if body_ctx != NULL (runs on both normal completion and abort/reset/disconnect). */

    cft_ws_open_fn ws_open;   /* Return non-NULL ws_ctx to accept upgrade (200 + open stream); return NULL to reject (sends res status, default 502 if unchanged). */
    cft_ws_data_fn ws_data;   /* Called in tunnel task when bytes arrive from the edge on the WebSocket stream. */
    cft_ws_close_fn ws_close; /* Called once in tunnel task when the WebSocket stream closes (EOF, RST_STREAM, cft_ws_close, or tunnel end). */
} cft_config_t;

cft_tunnel_t *cft_tunnel_new(const cft_config_t *cfg);
/* Free the tunnel. Not while cft_tunnel_run() is running. Outstanding cft_deferred_t handles stay valid
 * (completing one afterwards returns CFT_ERR_GONE and releases it on the caller's thread). */
void cft_tunnel_free(cft_tunnel_t *t);

/*
 * Connect, register and serve until the connection ends or cft_tunnel_stop()
 * is called.
 *   0              graceful stop (unregistered), also when the stop came during connect/handshake
 *   CFT_DRAINED    GOAWAY(NO_ERROR) from the edge on a registered connection, and in-flight requests
 *                  finished (or the edge closed the connection meanwhile): reconnect after a short
 *                  delay with jitter. Every other GOAWAY is an error and keeps the backoff.
 *   negative       error; call again to reconnect after a backoff, unless cft_tunnel_should_retry()
 *                  is false; cft_tunnel_retry_after_ms() is the edge's hint
 * Liveness: a run ends with CFT_ERR_TIMEOUT when nothing was received for idle_timeout_ms, when a
 * send stalls for send_timeout_ms (also: a stop request cannot unregister while a send is stalled),
 * or when the registration is not complete register_timeout_ms after TLS came up.
 */
int cft_tunnel_run(cft_tunnel_t *t);

/*
 * Request a graceful stop (unregisters from the edge). Safe from a signal
 * handler or another task. The request is latched: if no run is active the
 * next cft_tunnel_run() returns 0 immediately. The run that returns 0 because
 * of a stop consumes it, so the tunnel can be started again afterwards. A DNS
 * lookup in progress is not interruptible (connect and TLS are).
 */
void cft_tunnel_stop(cft_tunnel_t *t);

/* After a failed run: suggested backoff from the edge (0..600000 ms), or 0. */
uint32_t cft_tunnel_retry_after_ms(const cft_tunnel_t *t);

/* After a failed run: false if the edge said not to retry (the run returned CFT_ERR_FATAL). */
bool cft_tunnel_should_retry(const cft_tunnel_t *t);

/* Request accessors (valid only inside the handler; copy what you need before deferring). */
const char *cft_req_method(const cft_request_t *req);
const char *cft_req_path(const cft_request_t *req);
const char *cft_req_host(const cft_request_t *req);
const char *cft_req_header(const cft_request_t *req, const char *name); /* case-insensitive */
size_t cft_req_header_count(const cft_request_t *req);
bool cft_req_header_at(const cft_request_t *req, size_t idx, const char **name, const char **value);
const uint8_t *cft_req_body(const cft_request_t *req, size_t *len);
void *cft_req_body_ctx(const cft_request_t *req); /* Returns the body_ctx returned by req_body_begin, or NULL if buffered. */

/*
 * Response builders. Default: 200, no body. Data is copied.
 *
 * Headers: cft_res_header() returns CFT_ERR_ARG for names or values containing
 * ASCII control characters (except HTAB `\t` in values; NUL ends a C string), for an
 * empty name or one that is not an RFC 9110 token (letters, digits and
 * !#$%&'*+-.^_`|~ only), and for names the edge reserves (":*",
 * "cf-int-*", "cf-cloudflared-*", "cf-proxy-*"); CFT_ERR_NOMEM on OOM. A
 * "Content-Length" header is not added to the list but replaces the length cftunnel
 * would compute (it must be decimal digits; for a buffered body it must match the body
 * length, otherwise the real length wins and a warning is logged). Status 101
 * is sent as 200, values outside 200..599 as 500. HEAD, 204 and 304 responses carry
 * no body (a body the handler wrote is dropped), 204 and 304 no Content-Length.
 */
void cft_res_status(cft_response_t *res, int status);
int cft_res_header(cft_response_t *res, const char *name, const char *value);
void cft_res_reset_headers(cft_response_t *res);
int cft_res_write(cft_response_t *res, const void *data, size_t len); /* buffered body; not with cft_res_stream */
int cft_res_print(cft_response_t *res, const char *str);

/*
 * Streaming body (pull model, the body never sits in RAM as a whole).
 * read_fn(ctx, buf, len) runs in the tunnel task and returns
 *   n > 0        n bytes written to buf (n <= len)
 *   0            end of body
 *   CFT_AGAIN    no data yet; the tunnel asks again about every read poll interval (250 ms)
 *   other < 0    error, the stream is reset
 * Without a Content-Length header the body is sent without a length (the edge streams it).
 * The optional cleanup callback runs exactly once when the body ended, the stream was reset or
 * closed, the tunnel run ended, or (never sent) the response was dropped. It runs in the tunnel
 * task, also for a deferred response whose completion returned CFT_ERR_GONE (that one is queued
 * and released by the tunnel task on its next loop iteration, at the end of the run, or in
 * cft_tunnel_free(); while no run is active it waits for one of those). The single exception is a
 * handle completed after cft_tunnel_free(): then it runs in the thread that called
 * cft_deferred_complete(). read_fn must not block.
 */
#define CFT_AGAIN (-100)
typedef int (*cft_stream_read_fn)(void *ctx, uint8_t *buf, size_t len);
typedef void (*cft_stream_cleanup_fn)(void *ctx);
int cft_res_stream(cft_response_t *res, cft_stream_read_fn read_fn, void *ctx);
void cft_res_stream_cleanup(cft_response_t *res, cft_stream_cleanup_fn cleanup); /* after cft_res_stream */

/*
 * Deferred responses: answer after the handler returned, e.g. from another task.
 *
 *   static void handler(req, res, user) {
 *       cft_deferred_t *d = cft_res_defer(res);   // handler returns without filling res
 *       hand d to a worker task                   // the request is gone after return: copy what you need
 *   }
 *   // worker, any task/thread:
 *   cft_response_t *r = cft_deferred_response(d); // private builder, same API as above (also cft_res_stream)
 *   cft_res_print(r, "done\n");
 *   cft_deferred_complete(d);                     // consumes d
 *
 * cft_deferred_complete() hands the response to the tunnel task, which sends it on its
 * next poll tick (<= 250 ms). It returns CFT_ERR_GONE if the visitor's stream was reset or
 * closed (or the tunnel reconnected) in the meantime; the response is then discarded (its
 * stream cleanup runs in the tunnel task, see cft_res_stream_cleanup). It is safe to call even
 * after cft_tunnel_free(). Every handle must be completed exactly once. Do not touch the
 * handle afterwards. The edge cancels requests that are still unanswered after ~125 s (524).
 * Not ISR-safe: call from a task/thread, never from an interrupt handler or an ISR-dispatched
 * timer callback.
 */
/* NULL on OOM, if res is not the handler's own response (e.g. the one from cft_deferred_response()),
 * after the handler returned, or if the response was already deferred (once per request). */
cft_deferred_t *cft_res_defer(cft_response_t *res);
cft_response_t *cft_deferred_response(cft_deferred_t *d);
int cft_deferred_complete(cft_deferred_t *d);

int cft_ws_send(cft_ws_t *ws, const void *data, size_t len); /* Thread-safe (uses cft_lock); queues bytes to send (capped at 64 KiB -> CFT_ERR_NOMEM if full, CFT_ERR_GONE if closed). When called from another thread while the tunnel is idle, bytes are flushed on the next poll tick (up to CONFIG_CFT_READ_TIMEOUT_MS, 250 ms by default). Valid from ws_open until ws_close returns, or while holding a cft_ws_ref() reference. */
void cft_ws_close(cft_ws_t *ws); /* Thread-safe; signals EOF so the stream sends END_STREAM once queued bytes flush (same up to CONFIG_CFT_READ_TIMEOUT_MS / 250 ms idle poll latency when called cross-thread). */
void cft_ws_ref(cft_ws_t *ws);   /* Thread-safe; take an extra reference so cross-thread senders can safely call cft_ws_send()/cft_ws_close() even if the stream closes concurrently. */
void cft_ws_unref(cft_ws_t *ws); /* Thread-safe; release a reference acquired with cft_ws_ref(), freeing ws once the last reference is dropped. */

#ifdef __cplusplus
}
#endif
