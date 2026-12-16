/*
 * CfTunnel: a thin C++ wrapper around the C API in cftunnel.h for Arduino (PlatformIO) and ESP-IDF C++.
 *
 *   CfTunnel tunnel;
 *   tunnel.on("/", [](CfRequest &req, CfResponse &res) { res.header("Content-Type", "text/plain"); res.print("hi\n"); });
 *   tunnel.onNotFound([](CfRequest &, CfResponse &res) { res.status(404); res.print("nope\n"); });
 *   tunnel.begin(TOKEN);   // after the network is up
 *
 * begin() starts 1 (or 2, via haConnections) FreeRTOS tasks that run cft_tunnel_run() in a loop with the reconnect
 * policy of examples/esp_idf_hello (exponential backoff 1..60 s with equal jitter, at least the edge's retry-after
 * hint, CFT_DRAINED handled with at most 5 quick reconnects per minute, stop on a fatal rejection). The C API stays
 * the primary API: the wrapper only adds routing and that loop; raw() gives access to the underlying handles.
 *
 * Threading: handlers run on a tunnel task, not on the Arduino loop() task (and may run on either task when
 * haConnections == 2). Share data with loop() and across concurrent handlers the way you would with any second task
 * (volatile/atomics/mutex). Handlers must be short (see cftunnel.h: nothing is served on that connection while one
 * runs); use CfResponse::stream() or raw()+cft_res_defer() for slow work. Register routes before begin():
 * on()/onNotFound() are refused while the tunnel runs (the route table is read by the tunnel tasks without a lock).
 * CfRequest/CfResponse are only valid inside the handler.
 *
 * No exceptions and no RTTI are used by the wrapper. Handlers are std::function (a capturing lambda larger than
 * the small-object buffer allocates).
 */
#pragma once

#include <stddef.h>
#include <stdint.h>

#include <functional>
#include <utility>

#include "cftunnel.h"

#ifdef ARDUINO
#include <WString.h>
#endif

class CfRequest {
public:
    explicit CfRequest(const cft_request_t *req) : req_(req) {}
    const char *method() const { return cft_req_method(req_); }
    /* The request target as received (may include "?query"). */
    const char *path() const { return cft_req_path(req_); }
    /* The part after '?', or "" when there is none. */
    const char *query() const;
    const char *host() const { return cft_req_host(req_); }
    /* Case-insensitive; NULL if absent. */
    const char *header(const char *name) const { return cft_req_header(req_, name); }
    /* Buffered body (up to the configured max_request_body); not NUL-terminated. */
    const uint8_t *body() const {
        size_t n = 0;
        return cft_req_body(req_, &n);
    }
    size_t bodyLength() const {
        size_t n = 0;
        cft_req_body(req_, &n);
        return n;
    }
    const cft_request_t *raw() const { return req_; }

private:
    const cft_request_t *req_;
};

class CfResponse {
public:
    explicit CfResponse(cft_response_t *res) : res_(res) {}
    /* Default 200. */
    void status(int code) { cft_res_status(res_, code); }
    /* false if the header was refused (bad name/value, reserved name) or out of memory. */
    bool header(const char *name, const char *value) { return cft_res_header(res_, name, value) == CFT_OK; }
    /* Buffered body (data is copied); not combinable with stream(). Return false on error. */
    bool write(const void *data, size_t len) { return cft_res_write(res_, data, len) == CFT_OK; }
    bool print(const char *str) { return cft_res_print(res_, str) == CFT_OK; }
#ifdef ARDUINO
    bool print(const String &str) { return write(str.c_str(), str.length()); }
#endif
    /* Streamed body, see cft_res_stream(): read(ctx, buf, len) returns n>0, 0 at the end, CFT_AGAIN, or <0 on error.
     * cleanup (optional) runs exactly once when the body is done or dropped. */
    bool stream(cft_stream_read_fn read, void *ctx, cft_stream_cleanup_fn cleanup = nullptr) {
        if (cft_res_stream(res_, read, ctx) != CFT_OK) return false;
        if (cleanup) cft_res_stream_cleanup(res_, cleanup);
        return true;
    }
    cft_response_t *raw() { return res_; }

private:
    cft_response_t *res_;
};

class CfTunnel {
public:
    typedef std::function<void(CfRequest &, CfResponse &)> Handler;
    static constexpr size_t kMaxConns = 2;

    CfTunnel();
    ~CfTunnel();
    CfTunnel(const CfTunnel &) = delete;
    CfTunnel &operator=(const CfTunnel &) = delete;

    /* Route for an exact path (the query string is ignored). A "GET" route also answers HEAD. false if the tunnel
     * already runs or on out-of-memory. First match wins. */
    bool on(const char *path, Handler handler) { return addRoute(nullptr, path, std::move(handler)); }
    bool on(const char *method, const char *path, Handler handler) { return addRoute(method, path, std::move(handler)); }
    /* Called when no route matches. Default: 404 "not found". */
    bool onNotFound(Handler handler);

    /* Create the tunnel(s) and start their task(s). Call once the network is up (it connects at once and retries in
     * the background). Returns false for an invalid token, out of memory, or when already started. The token is not
     * kept. stackSize in bytes (default 10240: about 6 KB are used by TLS/HTTP/2, the rest is for handlers),
     * core -1 = no affinity, haConnections clamped to 1..kMaxConns (2 starts HA conn_index 0 and 1 sharing one
     * connector_id). */
    bool begin(const char *token, uint32_t stackSize = 10240, unsigned priority = 5, int core = -1,
               uint8_t haConnections = 1);
    /* Same with a full configuration (edge host, limits, timeouts); cfg.handler and cfg.user are overwritten. */
    bool begin(const cft_config_t &cfg, uint32_t stackSize = 10240, unsigned priority = 5, int core = -1,
               uint8_t haConnections = 1);

    /* Graceful stop: unregisters, ends the task(s) and frees the tunnel(s); blocks up to ~10 s for that. Safe to call
     * when not started. Returns false if any task did not finish in time (it still ends by itself). */
    bool end();
    bool running() const;
    /* Minimum bytes of stack never used so far across running tunnel tasks (0 when not running). */
    uint32_t stackFree() const;
    /* The underlying C tunnel for connection index (NULL when out of range or not started). Only safe to use while the
     * tunnel is running and not concurrently with end(), ~CfTunnel(), or tunnel task exit. */
    cft_tunnel_t *raw(size_t index = 0);

private:
    struct Route;
    struct ConnSlot {
        CfTunnel *owner = nullptr;
        uint8_t index = 0;
        cft_tunnel_t *tunnel = nullptr;
        void *task = nullptr; /* TaskHandle_t */
        bool running = false;
        bool taskDone = true;
    };

    bool addRoute(const char *method, const char *path, Handler handler);
    void freeRoutes();
    bool canModifyRoutesLocked() const;
    bool allTasksDoneLocked() const;
    bool stop(bool waitForever);
    static void dispatch(const cft_request_t *req, cft_response_t *res, void *user);
    static void taskMain(void *arg);
    void loop(ConnSlot &slot);

    Route *routes_ = nullptr;
    Route *routesTail_ = nullptr;
    Handler notFound_;
    ConnSlot conns_[kMaxConns];
    void *lock_ = nullptr;    /* SemaphoreHandle_t (mutex) */
    void *doneSem_ = nullptr; /* SemaphoreHandle_t (binary) */
    uint32_t gen_ = 0;
};
