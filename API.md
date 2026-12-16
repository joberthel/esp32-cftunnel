# API Reference

Complete reference for `esp32-cftunnel`:

- [C++ Wrapper (`CfTunnel.hpp`)](#c-wrapper-cftunnelhpp)
- [Core C API (`cftunnel.h`)](#core-c-api-cftunnelh)
  - [Return Codes](#return-codes)
  - [Configuration (`cft_config_t`) & Kconfig](#configuration-cft_config_t--kconfig)
  - [Lifecycle](#lifecycle)
  - [Request Accessors](#request-accessors)
  - [Buffered Responses](#buffered-responses)
  - [Streaming Responses](#streaming-responses)
  - [Deferred Responses](#deferred-responses)
  - [Streaming Request Bodies](#streaming-request-bodies)
  - [WebSockets](#websockets)
- [Local HTTP/1.1 Proxy (`cft_proxy.h`)](#local-http11-proxy-cft_proxyh)
- [NVS Persistence (`cft_nvs.h`)](#nvs-persistence-cft_nvsh)
- [Threading & ISR Rules](#threading--isr-rules)

---

## C++ Wrapper (`CfTunnel.hpp`)

Available on Arduino (PlatformIO) and ESP-IDF C++. Uses no exceptions and no RTTI.

### `CfTunnel`

| Method | Description |
|---|---|
| `bool on(const char *path, Handler handler)` | Register a route matching any HTTP method for an exact path (query string ignored). First match wins. Register routes before `begin()`. |
| `bool on(const char *method, const char *path, Handler handler)` | Register a route for a specific method (`"GET"` also matches `"HEAD"`). |
| `bool onNotFound(Handler handler)` | Fallback handler when no route matches (default: `404 not found`). |
| `bool begin(const char *token, uint32_t stackSize = 10240, unsigned priority = 5, int core = -1, uint8_t haConnections = 1)` | Start 1 or 2 (`haConnections = 2`) FreeRTOS tunnel tasks with automatic reconnect backoff (`1..60 s` + jitter, respecting `retry_after` and `CFT_DRAINED`). Call after network is up. |
| `bool begin(const cft_config_t &cfg, uint32_t stackSize = 10240, unsigned priority = 5, int core = -1, uint8_t haConnections = 1)` | Same as above, using a custom `cft_config_t` (`cfg.handler` and `cfg.user` are overwritten by the router). |
| `bool end()` | Gracefully unregister, stop task(s), and free resources (blocks up to ~10 s). |
| `bool running() const` | `true` while at least one tunnel task is active. |
| `uint32_t stackFree() const` | Minimum unused stack bytes across running tunnel tasks (`0` if not running). |
| `cft_tunnel_t *raw(size_t index = 0)` | Underlying C handle for connection `index`, or `nullptr`. |

### `CfRequest` & `CfResponse`

Valid only inside the route handler (`using Handler = std::function<void(CfRequest &, CfResponse &)>`).

- **`CfRequest`:** `method()`, `path()`, `query()`, `host()`, `header(name)` (case-insensitive), `body()`, `bodyLength()`, `raw()`.
- **`CfResponse`:** `status(code)`, `header(name, value)`, `write(data, len)`, `print(const char *)`, `print(const String &)` (Arduino), `stream(read_fn, ctx, cleanup = nullptr)`, `raw()`.

---

## Core C API (`cftunnel.h`)

### Return Codes

| Code | Value | Meaning |
|---|---:|---|
| `CFT_OK` | `0` | Success (for `cft_tunnel_run()`: graceful stop via `cft_tunnel_stop()`). |
| `CFT_DRAINED` | `1` | `cft_tunnel_run()`: registered connection received `GOAWAY(NO_ERROR)` and drained in-flight requests. Reconnect after a short jittered delay. |
| `CFT_ERR_CONNECT` | `-1` | DNS or TCP connect failed / timed out. |
| `CFT_ERR_TLS` | `-2` | TLS setup, handshake, or certificate verification failed. |
| `CFT_ERR_PROTOCOL` | `-3` | HTTP/2 or Cap'n Proto RPC protocol error. |
| `CFT_ERR_REGISTER` | `-4` | Edge rejected registration; retrying may succeed (check `cft_tunnel_retry_after_ms()`). |
| `CFT_ERR_CLOSED` | `-5` | Edge closed connection or sent a non-`NO_ERROR` / pre-registration `GOAWAY`. |
| `CFT_ERR_NOMEM` | `-6` | Out of memory (or WebSocket outbound queue full). |
| `CFT_ERR_ARG` | `-7` | Invalid argument or invalid/reserved response header. |
| `CFT_ERR_GONE` | `-8` | Stream already closed (`cft_deferred_complete()`, `cft_ws_send()`). |
| `CFT_ERR_TIMEOUT` | `-9` | `idle_timeout_ms`, `send_timeout_ms`, or `register_timeout_ms` expired. |
| `CFT_ERR_FATAL` | `-10` | Edge rejected registration permanently (e.g. revoked token, deleted tunnel). Do not retry. |

### Configuration (`cft_config_t`) & Kconfig

Any `0` / `NULL` field falls back to its Kconfig default (`Cloudflare Tunnel (cftunnel)`) on ESP-IDF or `-DCONFIG_CFT_*` on PlatformIO. Strings are copied by `cft_tunnel_new()`.

| Field | Kconfig / Macro | Default | Description |
|---|---|---|---|
| `token` | — | *(required)* | Tunnel token from Cloudflare Zero Trust dashboard. |
| `edge_host` | `CONFIG_CFT_EDGE_HOST` | `region1.v2.argotunnel.com` | Edge hostname. When `NULL`, automatically alternates between `region1` and `region2.v2.argotunnel.com` after failed runs. |
| `edge_port` | `CONFIG_CFT_EDGE_PORT` | `7844` | Edge TCP port. |
| `conn_index` | — | `0` | `0..3`, distinct per parallel HA connection. |
| `connector_id` | — | `NULL` | 16-byte persistent UUID (e.g. from `cft_nvs_connector_id()`); `NULL` generates a random UUID per run. |
| `client_version` / `client_arch` | — | library default | Reported to the edge during registration. |
| `max_request_body` | `CONFIG_CFT_MAX_REQUEST_BODY` | `16384` B | Max buffered request body size; larger bodies get `413`. |
| `max_streams` | `CONFIG_CFT_MAX_STREAMS` | `8` | Max concurrent HTTP/2 visitor streams. |
| — | `CONFIG_CFT_READ_TIMEOUT_MS` | `250` ms | TLS read poll interval before checking the stop flag and flushing pending output (10–5000 ms). |
| `idle_timeout_ms` | `CONFIG_CFT_IDLE_TIMEOUT_MS` | `15000` ms | Reconnect if no bytes arrive from the edge this long (edge PINGs every ~5 s). |
| `handshake_timeout_ms` | `CONFIG_CFT_HANDSHAKE_TIMEOUT_MS` | `15000` ms | TCP connect + TLS handshake deadline (after DNS). |
| `send_timeout_ms` | `CONFIG_CFT_SEND_TIMEOUT_MS` | `10000` ms | `SO_SNDTIMEO` stall timeout. |
| `drain_timeout_ms` | `CONFIG_CFT_DRAIN_TIMEOUT_MS` | `30000` ms | Max wait for in-flight requests after `GOAWAY(NO_ERROR)`. |
| `register_timeout_ms` | `CONFIG_CFT_REGISTER_TIMEOUT_MS` | `15000` ms | Deadline from TLS up to completed registration. |
| `send_budget_bytes` | `CONFIG_CFT_SEND_BUDGET_BYTES` | `16384` B | Max bytes sent per event-loop tick before servicing incoming frames (keeps PING ACKs flowing during big streams). |
| `handler` / `user` | — | *(required)* | Request handler callback and user context pointer. |
| `req_body_begin` / `req_body_chunk` / `req_body_cleanup` | — | `NULL` | Optional streaming request body callbacks. |
| `ws_open` / `ws_data` / `ws_close` | — | `NULL` | Optional WebSocket callbacks. |

### Lifecycle

```c
cft_tunnel_t *cft_tunnel_new(const cft_config_t *cfg);
int           cft_tunnel_run(cft_tunnel_t *t);       // blocks until stop or disconnect
void          cft_tunnel_stop(cft_tunnel_t *t);      // thread/signal-safe, latched
void          cft_tunnel_free(cft_tunnel_t *t);      // call only when run() is not active
uint32_t      cft_tunnel_retry_after_ms(const cft_tunnel_t *t);
bool          cft_tunnel_should_retry(const cft_tunnel_t *t);
```

### Request Accessors

Valid only inside `handler` (copy anything you need before deferring):

```c
const char    *cft_req_method(const cft_request_t *req);
const char    *cft_req_path(const cft_request_t *req);
const char    *cft_req_host(const cft_request_t *req);
const char    *cft_req_header(const cft_request_t *req, const char *name); // case-insensitive
size_t         cft_req_header_count(const cft_request_t *req);
bool           cft_req_header_at(const cft_request_t *req, size_t idx,
                                 const char **name, const char **value);
const uint8_t *cft_req_body(const cft_request_t *req, size_t *len);
void          *cft_req_body_ctx(const cft_request_t *req); // non-NULL if streamed
```

### Buffered Responses

Default status is `200` with an empty body. Data is copied.

```c
void cft_res_status(cft_response_t *res, int status);
int  cft_res_header(cft_response_t *res, const char *name, const char *value);
void cft_res_reset_headers(cft_response_t *res);
int  cft_res_write(cft_response_t *res, const void *data, size_t len);
int  cft_res_print(cft_response_t *res, const char *str);
```

Header rules: `cft_res_header()` rejects CR/LF/NUL, non-RFC 9110 token names, and edge-reserved prefixes (`:`, `cf-int-`, `cf-cloudflared-`, `cf-proxy-`). `HEAD`, `204`, and `304` responses drop any body.

### Streaming Responses

Pull model so large bodies never sit fully in RAM (cannot be combined with `cft_res_write()`):

```c
int  cft_res_stream(cft_response_t *res, cft_stream_read_fn read_fn, void *ctx);
void cft_res_stream_cleanup(cft_response_t *res, cft_stream_cleanup_fn cleanup);
```

`read_fn(ctx, buf, len)` runs in the tunnel task, must not block, and returns:
- `n > 0`: `n` bytes written to `buf`
- `0`: end of body (EOF)
- `CFT_AGAIN` (`-100`): no data ready yet (polled again within ~250 ms)
- other `< 0`: error (resets stream)

`cleanup(ctx)` runs exactly once when the stream finishes, resets, or is dropped.

### Deferred Responses

Return from `handler` immediately and answer later from another task/thread:

```c
cft_deferred_t *cft_res_defer(cft_response_t *res);          // call once inside handler
cft_response_t *cft_deferred_response(cft_deferred_t *d);    // private response builder
int             cft_deferred_complete(cft_deferred_t *d);    // consumes d; returns CFT_OK or CFT_ERR_GONE
```

Every `cft_deferred_t` must be completed exactly once. Safe to call even after `cft_tunnel_free()`.

### Streaming Request Bodies

For large uploads (e.g. OTA) without buffering in RAM:

- `req_body_begin(req, user)` — called when headers finish on a request with a body. Return a non-`NULL` `body_ctx` to stream chunks (bypasses `max_request_body` / `413`), or `NULL` to fall back to normal buffering.
- `req_body_chunk(body_ctx, data, len)` — called per incoming `DATA` chunk. Return `0` to continue or `< 0` to abort and reset the stream.
- `req_body_cleanup(body_ctx)` — called once when the stream finishes or aborts.

Inside `handler`, retrieve `body_ctx` via `cft_req_body_ctx(req)`.

### WebSockets

Set `ws_open`, `ws_data`, and `ws_close` in `cft_config_t`:

- `ws_open(ws, req, res, user)` — return non-`NULL` `ws_ctx` to accept (`200` + open stream), or `NULL` to reject (sends `res` status, default `502`).
- `ws_data(ws, ws_ctx, data, len)` — called in the tunnel task when bytes arrive.
- `ws_close(ws, ws_ctx)` — called once in the tunnel task when the stream closes.

Thread-safe outbound functions (valid from `ws_open` until `ws_close` returns, or longer when holding a reference via `cft_ws_ref()`):

```c
int  cft_ws_send(cft_ws_t *ws, const void *data, size_t len); // 64 KiB queue -> CFT_ERR_NOMEM if full, CFT_ERR_GONE if closed
void cft_ws_close(cft_ws_t *ws);                              // signals EOF once queued bytes flush
void cft_ws_ref(cft_ws_t *ws);                                // take a reference for cross-thread senders
void cft_ws_unref(cft_ws_t *ws);                              // release a reference (frees ws when count hits 0)
```

For cross-thread senders, call `cft_ws_ref(ws)` in `ws_open` before handing `ws` to a worker task/thread, and call `cft_ws_unref(ws)` once that sender is done. If the stream closes concurrently, `cft_ws_send()` safely returns `CFT_ERR_GONE` without use-after-free.

---

## Local HTTP/1.1 Proxy (`cft_proxy.h`)

Forward incoming tunnel requests to any local HTTP/1.1 server (`esp_http_server`, Arduino `WebServer`, etc.):

```c
typedef struct {
    const char *host;       // default "127.0.0.1"
    uint16_t port;          // required, non-zero
    uint32_t timeout_ms;    // connect/send/read timeout; default 10000
    uint32_t worker_stack;  // ESP-IDF worker task stack in bytes; default 6144
    uint8_t max_concurrent; // max concurrent worker tasks/threads (process-global across all cft_proxy_handler instances); default 4 (excess get 503)
} cft_proxy_config_t;

void cft_proxy_handler(const cft_request_t *req, cft_response_t *res, void *user);
uint32_t cft_proxy_active_workers(void); // process-global active worker count across all instances
```

Pass `cft_proxy_handler` as `cfg.handler` and `&proxy_cfg` as `cfg.user`. Each request is deferred and handled on a detached worker task, then streamed back over a non-blocking socket via `cft_res_stream()`. Note that `max_concurrent` and `cft_proxy_active_workers()` are process-global across all `cft_proxy_handler` instances.

---

## NVS Persistence (`cft_nvs.h`)

Optional ESP-IDF helpers using NVS namespace `"cftunnel"`. Call `nvs_flash_init()` beforehand. On host builds every function returns `-1`.

```c
int cft_nvs_connector_id(uint8_t out[16]);                 // load or generate+save persistent UUIDv4
int cft_nvs_load_token(char *buf, size_t buf_len);         // load NUL-terminated token
int cft_nvs_save_token(const char *token);                 // save token and commit
int cft_nvs_clear_token(void);                             // erase token (missing key returns 0)
```

---

## Threading & ISR Rules

| Function | Tunnel Task | Other Tasks / Threads | Signal Handler | ISR |
|---|:---:|:---:|:---:|:---:|
| `cft_tunnel_new()` / `cft_tunnel_free()` / `cft_tunnel_retry_after_ms()` / `cft_tunnel_should_retry()` | No (not during `run()`) | Yes | No | No |
| `cft_tunnel_run()` / `cft_req_*` / `cft_res_*` (incl. `cft_res_reset_headers()`) / `cft_proxy_handler()` | Yes | No | No | No |
| `cft_tunnel_stop()` | Yes | Yes | Yes | No |
| `cft_deferred_response()` / `cft_deferred_complete()` | Yes | Yes | No | No |
| `cft_ws_send()` / `cft_ws_close()` / `cft_ws_ref()` / `cft_ws_unref()` | Yes | Yes | No | No |
| `cft_proxy_active_workers()` / `cft_nvs_*()` | Yes | Yes | No | No |
| `CfTunnel::on()` / `onNotFound()` / `begin()` / `end()` / `running()` / `stackFree()` / `raw()` | — | Yes | No | No |
