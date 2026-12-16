/*
 * cloudflared HTTP/2 edge protocol, condensed:
 *
 *   1. TCP+TLS to <edge>:7844 with SNI "h2.cftunnel.com", verified against
 *      Cloudflare's own origin CA (no ALPN).
 *   2. Roles flip: we are the HTTP/2 *server* on that outbound connection.
 *   3. The edge opens a stream with "cf-cloudflared-proxy-connection-upgrade:
 *      control-stream". We answer 200 and run Cap'n Proto RPC over the two
 *      bodies: Bootstrap, then RegistrationServer.registerConnection(token).
 *   4. Every other stream is a visitor request. Response headers go
 *      base64-serialized into "cf-cloudflared-response-headers".
 */
#include "cftunnel.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#ifndef ESP_PLATFORM
#include <netinet/tcp.h> /* lwIP's version drags in raw tcp.h (tcp_connect clash); its sockets.h has TCP_NODELAY */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <fcntl.h>
#include <stdatomic.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <netdb.h>

#include <mbedtls/version.h>
#if MBEDTLS_VERSION_MAJOR < 4
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/entropy.h>
#endif
#include <mbedtls/error.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#if defined(MBEDTLS_PSA_CRYPTO_C) || MBEDTLS_VERSION_MAJOR >= 4
#include <psa/crypto.h>
#endif

#include <nghttp2/nghttp2.h>

#include "cft_ca.h"
#include "cft_port.h"
#include "cft_rpc.h"
#include "cft_token.h"

#define REGION1_EDGE "region1.v2.argotunnel.com"
#define REGION2_EDGE "region2.v2.argotunnel.com"
#define EDGE_SNI "h2.cftunnel.com"
#define DEFAULT_VERSION "2026.12.0"
#ifdef ESP_PLATFORM
/* The edge speaks TLS 1.3 only; a TLS 1.2 client gets alert protocol_version. */
#include "sdkconfig.h"
#ifndef CONFIG_MBEDTLS_SSL_PROTO_TLS1_3
#error "cftunnel needs CONFIG_MBEDTLS_SSL_PROTO_TLS1_3=y (the Cloudflare edge rejects TLS 1.2); enable it in menuconfig: Component config -> mbedTLS"
#endif
#endif

/* Defaults, the same as in Kconfig. On ESP-IDF the component's Kconfig values override them. They also make builds
 * without our Kconfig work (PlatformIO/Arduino, where ESP_PLATFORM is defined but no CONFIG_CFT_* exist) and
 * the host build. Override from build_flags with e.g. -DCONFIG_CFT_MAX_STREAMS=4. */
#ifndef CONFIG_CFT_EDGE_HOST
#define CONFIG_CFT_EDGE_HOST "region1.v2.argotunnel.com"
#endif
#ifndef CONFIG_CFT_EDGE_PORT
#define CONFIG_CFT_EDGE_PORT 7844
#endif
#ifndef CONFIG_CFT_MAX_REQUEST_BODY
#define CONFIG_CFT_MAX_REQUEST_BODY 16384
#endif
#ifndef CONFIG_CFT_MAX_STREAMS
#define CONFIG_CFT_MAX_STREAMS 8
#endif
#ifndef CONFIG_CFT_READ_TIMEOUT_MS
#define CONFIG_CFT_READ_TIMEOUT_MS 250
#endif
#ifndef CONFIG_CFT_IDLE_TIMEOUT_MS
#define CONFIG_CFT_IDLE_TIMEOUT_MS 15000
#endif
#ifndef CONFIG_CFT_HANDSHAKE_TIMEOUT_MS
#define CONFIG_CFT_HANDSHAKE_TIMEOUT_MS 15000
#endif
#ifndef CONFIG_CFT_SEND_TIMEOUT_MS
#define CONFIG_CFT_SEND_TIMEOUT_MS 10000
#endif
#ifndef CONFIG_CFT_DRAIN_TIMEOUT_MS
#define CONFIG_CFT_DRAIN_TIMEOUT_MS 30000
#endif
#ifndef CONFIG_CFT_REGISTER_TIMEOUT_MS
#define CONFIG_CFT_REGISTER_TIMEOUT_MS 15000
#endif
#ifndef CONFIG_CFT_SEND_BUDGET_BYTES
#define CONFIG_CFT_SEND_BUDGET_BYTES 16384
#endif
#define DEFAULT_EDGE CONFIG_CFT_EDGE_HOST
#define DEFAULT_PORT CONFIG_CFT_EDGE_PORT
#define DEFAULT_MAX_BODY CONFIG_CFT_MAX_REQUEST_BODY
#define DEFAULT_MAX_STREAMS CONFIG_CFT_MAX_STREAMS
#define READ_TIMEOUT_MS CONFIG_CFT_READ_TIMEOUT_MS
#define DEFAULT_IDLE_MS CONFIG_CFT_IDLE_TIMEOUT_MS
#define DEFAULT_HANDSHAKE_MS CONFIG_CFT_HANDSHAKE_TIMEOUT_MS
#define DEFAULT_SEND_MS CONFIG_CFT_SEND_TIMEOUT_MS
#define DEFAULT_DRAIN_MS CONFIG_CFT_DRAIN_TIMEOUT_MS
#define DEFAULT_REGISTER_MS CONFIG_CFT_REGISTER_TIMEOUT_MS
#define DEFAULT_SEND_BUDGET CONFIG_CFT_SEND_BUDGET_BYTES
#define UNREGISTER_GRACE_MS 3000
#define CTRL_IN_MAX (64 * 1024)
#define WS_OUT_MAX (64 * 1024)
#define MAX_REQ_HEADERS 64
#define CONFIG_SCAN_MAX 512      /* of a config push only this prefix is kept: the top-level "version" is all we need */
#define MAX_RETRY_AFTER_MS 600000
#define SLOW_HANDLER_MS 2000
#define RC_STOPPED 100           /* internal: run ended by cft_tunnel_stop() */

#if defined(__GNUC__) || defined(__clang__)
#define CFT_NOINLINE __attribute__((noinline))
#else
#define CFT_NOINLINE
#endif

#ifdef ESP_PLATFORM
#define DEFAULT_ARCH "esp32"
#elif defined(__APPLE__)
#define DEFAULT_ARCH "darwin"
#else
#define DEFAULT_ARCH "linux"
#endif

enum { Q_BOOTSTRAP = 0, Q_REGISTER = 1, Q_UNREGISTER = 2 };

typedef enum { RPC_IDLE, RPC_BOOTSTRAP_SENT, RPC_REGISTER_SENT, RPC_REGISTERED, RPC_UNREGISTER_SENT, RPC_DONE } rpc_state_t;
typedef enum { ST_HTTP, ST_CONTROL, ST_CONFIG, ST_WEBSOCKET, ST_TCP } stream_type_t;

typedef struct {
    char *name, *value;
} hdr_t;

typedef struct {
    uint8_t *p;
    size_t len, cap;
} buf_t;

struct cft_request {
    char *method, *path, *authority;
    hdr_t hdrs[MAX_REQ_HEADERS];
    size_t nhdrs;
    buf_t body;
    bool too_large;
    bool too_many_headers;
    bool oom;                       /* a body chunk could not be buffered: the stream is reset, no handler call */
    void *body_ctx;                 /* non-NULL when streaming request body via req_body_begin */
    bool body_aborted;              /* req_body_chunk returned < 0: stream reset, no handler call */
};

struct cft_response {
    int status;
    hdr_t *hdrs;
    size_t nhdrs;
    buf_t body;
    long long clen;                 /* handler-set Content-Length, -1 = unset */
    cft_stream_read_fn read_fn;     /* streaming body */
    cft_stream_cleanup_fn cleanup;
    void *ctx;
    cft_deferred_t *defer;          /* set by cft_res_defer() inside the handler */
    cft_tunnel_t *tun;              /* handler responses only: the owning tunnel (for cft_res_defer) */
    bool deferrable;                /* true only while the handler runs */
};

/* Shared between the tunnel task and a completing thread; all fields except res guarded by cft_lock(). */
struct cft_deferred {
    int refs;       /* the stream holds one, the completer one */
    bool closed;    /* stream gone: complete() reports CFT_ERR_GONE */
    bool ready;     /* complete() called, tunnel task has not picked it up yet */
    cft_tunnel_t *tun;                /* owner while it exists (NULL after cft_tunnel_free()) */
    cft_deferred_t *next, *prev;      /* in tun->defers (doubly linked) or, singly via next, in tun->gone */
    cft_response_t res; /* filled privately by the completer before ready is set */
};

struct cft_ws {
    int refs;
    buf_t out;
    size_t out_sent;
    bool eof;
    bool closed;
    bool dirty; /* needs nghttp2_session_resume_data on next poll_streams() */
    void *ws_ctx;
};

typedef struct stream {
    struct stream *next, *prev;
    int32_t id;
    stream_type_t type;
    size_t max_body;
    cft_request_t req;
    cft_response_t res;
    uint64_t sent;
    cft_deferred_t *defer; /* waiting for cft_deferred_complete() */
    cft_ws_t *ws;          /* non-NULL when ST_WEBSOCKET was accepted by ws_open */
    bool waiting;          /* body read_fn answered CFT_AGAIN, poll again on the next tick */
} stream_t;

struct cft_tunnel {
    cft_config_t cfg;
    cft_token_t tok;
    uint8_t connector_id[16];
    atomic_int stop_requested;
    char *own_host, *own_version, *own_arch; /* copies of the config strings */
    uint32_t retry_after_ms;
    bool should_retry;
    uint8_t attempts;
    bool region_failover; /* edge host not set by the caller: alternate region1/region2 after failed runs */
    uint8_t region;       /* 0 = region1, 1 = region2 (only used with region_failover) */

#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
#endif
    mbedtls_x509_crt ca;

    /* per run */
    mbedtls_net_context net;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    nghttp2_session *h2;
    stream_t *streams;
    int32_t ctrl_stream;
    buf_t ctrl_in, ctrl_out;
    size_t ctrl_out_sent;
    rpc_state_t rpc;
    uint32_t import_id;
    uint8_t origin_ip[16];
    size_t origin_ip_len;
    bool stopping;
    uint32_t stop_deadline;
    bool draining; /* GOAWAY(NO_ERROR) received on a registered connection */
    uint32_t drain_deadline;
    uint32_t last_rx_ms;
    int fatal;
    size_t sent_iter;         /* bytes written to the edge in this loop iteration (send budget) */
    bool budget_hit;          /* send_cb stopped because the budget was used up */
    int send_errno;           /* errno of the last failed socket send */
    bool cwin_logged;
    int32_t cwin_max;
    cft_deferred_t *defers;   /* all live deferred handles (guarded by cft_lock) */
    cft_deferred_t *gone;     /* handles completed after their stream vanished, released by the tunnel task */
    uint8_t rbuf[2048]; /* TLS read buffer, kept off the task stack so handlers get the stack */
};

/* ------------------------------------------------------------------ helpers */

static bool buf_append_ex(buf_t *b, const void *data, size_t len, bool zeroize_old) {
    if (len == 0) return true;
    if (len > SIZE_MAX - b->len) return false;
    size_t need = b->len + len;
    if (need > b->cap) {
        size_t cap = b->cap ? b->cap : 256;
        while (cap < need) {
            if (cap > SIZE_MAX / 2) {
                cap = need;
                break;
            }
            cap *= 2;
        }
        bool replace = zeroize_old && b->p;
        uint8_t *p = replace ? realloc(NULL, cap) : realloc(b->p, cap);
        if (!p) return false;
        if (replace) {
            if (b->len) memcpy(p, b->p, b->len);
            mbedtls_platform_zeroize(b->p, b->cap);
            free(b->p);
        }
        b->p = p;
        b->cap = cap;
    }
    memcpy(b->p + b->len, data, len);
    b->len = need;
    return true;
}

static bool buf_append(buf_t *b, const void *data, size_t len) {
    return buf_append_ex(b, data, len, false);
}

static void buf_free(buf_t *b) {
    free(b->p);
    memset(b, 0, sizeof(*b));
}

static void buf_free_zeroize(buf_t *b) {
    if (b->p && b->cap) mbedtls_platform_zeroize(b->p, b->cap);
    buf_free(b);
}

static char *dup_n(const uint8_t *s, size_t n) {
    char *p = malloc(n + 1);
    if (p) {
        memcpy(p, s, n);
        p[n] = 0;
    }
    return p;
}

/* Run the stream cleanup callback once. */
static void res_stream_done(cft_response_t *r) {
    if (r->cleanup) {
        cft_stream_cleanup_fn f = r->cleanup;
        r->cleanup = NULL;
        f(r->ctx);
    }
    r->read_fn = NULL;
}

static void defer_unref(cft_deferred_t *d, bool close);

static void res_free(cft_response_t *r) {
    if (r->defer) { /* deferred but never attached to a stream: drop the stream's reference */
        cft_deferred_t *d = r->defer;
        r->defer = NULL;
        defer_unref(d, true);
    }
    res_stream_done(r);
    cft_res_reset_headers(r);
    buf_free(&r->body);
    memset(r, 0, sizeof(*r));
    r->clen = -1;
}

static void res_init(cft_response_t *r) {
    memset(r, 0, sizeof(*r));
    r->status = 200;
    r->clen = -1;
}

/* Remove d from tun->defers. Caller holds cft_lock and d is in that list (or detached: tun == NULL). */
static void defer_unlink(cft_deferred_t *d) {
    if (d->prev) d->prev->next = d->next;
    else if (d->tun) d->tun->defers = d->next;
    if (d->next) d->next->prev = d->prev;
    d->next = d->prev = NULL;
}

/* Drop one reference; the last one frees the handle and whatever response is still in it. */
static void defer_unref(cft_deferred_t *d, bool close) {
    cft_lock();
    if (close) d->closed = true;
    bool last = --d->refs == 0;
    if (last) defer_unlink(d);
    cft_unlock();
    if (last) {
        res_free(&d->res);
        free(d);
    }
}

static void ws_unref(cft_ws_t *ws) {
    cft_lock();
    bool last = --ws->refs == 0;
    cft_unlock();
    if (last) {
        buf_free(&ws->out);
        free(ws);
    }
}

static void fail(cft_tunnel_t *t, int code) {
    if (!t->fatal) t->fatal = code;
}

static void log_mbedtls(const char *what, int rc) {
    char msg[128];
    mbedtls_strerror(rc, msg, sizeof(msg));
    CFT_LOGE("%s: -0x%04x %s", what, (unsigned)-rc, msg);
}

/* ------------------------------------------------------------- stream list */

static stream_t *stream_new(cft_tunnel_t *t, int32_t id) {
    stream_t *s = calloc(1, sizeof(*s));
    if (!s) return NULL;
    s->id = id;
    s->type = ST_HTTP;
    s->max_body = t->cfg.max_request_body;
    res_init(&s->res);
    s->next = t->streams;
    if (t->streams) t->streams->prev = s;
    t->streams = s;
    return s;
}

static void stream_free(cft_tunnel_t *t, stream_t *s) {
    if (s->prev) s->prev->next = s->next;
    else t->streams = s->next;
    if (s->next) s->next->prev = s->prev;
    if (s->req.body_ctx && t->cfg.req_body_cleanup) {
        t->cfg.req_body_cleanup(s->req.body_ctx);
        s->req.body_ctx = NULL;
    }
    free(s->req.method);
    free(s->req.path);
    free(s->req.authority);
    for (size_t i = 0; i < s->req.nhdrs; i++) {
        free(s->req.hdrs[i].name);
        free(s->req.hdrs[i].value);
    }
    buf_free(&s->req.body);
    res_free(&s->res);
    if (s->defer) defer_unref(s->defer, true);
    if (s->ws) {
        cft_ws_t *ws = s->ws;
        s->ws = NULL;
        cft_lock();
        ws->closed = true;
        cft_unlock();
        if (t->cfg.ws_close) t->cfg.ws_close(ws, ws->ws_ctx);
        ws_unref(ws);
    }
    free(s);
}

/* ---------------------------------------------------------- control stream */

static void rpc_send(cft_tunnel_t *t, const uint8_t *msg, size_t len) {
    if (!len) {
        CFT_LOGE("rpc message did not fit in buffer");
        fail(t, CFT_ERR_PROTOCOL);
        return;
    }
    if (!buf_append_ex(&t->ctrl_out, msg, len, true)) {
        fail(t, CFT_ERR_NOMEM);
        return;
    }
    if (t->ctrl_stream > 0) nghttp2_session_resume_data(t->h2, t->ctrl_stream);
}

static CFT_NOINLINE void send_register(cft_tunnel_t *t) {
    uint8_t buf[1024];
    cft_register_params_t p = {
        .account_tag = t->tok.account_tag,
        .tunnel_secret = t->tok.secret,
        .tunnel_secret_len = t->tok.secret_len,
        .tunnel_id = t->tok.tunnel_id,
        .client_id = t->connector_id,
        .version = t->cfg.client_version,
        .arch = t->cfg.client_arch,
        .origin_ip = t->origin_ip_len ? t->origin_ip : NULL,
        .origin_ip_len = t->origin_ip_len,
        .conn_index = t->cfg.conn_index,
        .num_previous_attempts = t->attempts,
    };
    rpc_send(t, buf, cft_rpc_register(buf, sizeof(buf), Q_REGISTER, t->import_id, &p));
    mbedtls_platform_zeroize(buf, sizeof(buf));
    t->rpc = RPC_REGISTER_SENT;
}

static CFT_NOINLINE bool handle_return(cft_tunnel_t *t, const cft_rpc_msg_t *msg, uint8_t *buf, size_t buf_len) {
    switch (msg->id) {
    case Q_BOOTSTRAP:
        if (t->rpc != RPC_BOOTSTRAP_SENT) {
            CFT_LOGW("unexpected bootstrap return in rpc state %d", (int)t->rpc);
            return false;
        }
        if (msg->is_exception || !cft_rpc_bootstrap_cap(msg, &t->import_id)) {
            CFT_LOGE("bootstrap failed: %s", msg->reason[0] ? msg->reason : "no capability in result");
            fail(t, CFT_ERR_PROTOCOL);
            return false;
        }
        CFT_LOGD("bootstrap ok, registration server is import %u", (unsigned)t->import_id);
        /* keep the capability: releaseResultCaps = false */
        rpc_send(t, buf, cft_rpc_finish(buf, buf_len, Q_BOOTSTRAP, false));
        return true;

    case Q_REGISTER: {
        if (t->rpc != RPC_REGISTER_SENT) {
            CFT_LOGW("unexpected register return in rpc state %d", (int)t->rpc);
            return false;
        }
        rpc_send(t, buf, cft_rpc_finish(buf, buf_len, Q_REGISTER, true));
        cft_register_result_t r;
        if (!cft_rpc_register_result(msg, &r)) {
            CFT_LOGE("registerConnection: malformed result");
            fail(t, CFT_ERR_PROTOCOL);
            return false;
        }
        if (!r.ok) {
            long long ms = r.retry_after_ns / 1000000;
            if (ms < 0) ms = 0;
            if (ms > MAX_RETRY_AFTER_MS) ms = MAX_RETRY_AFTER_MS;
            CFT_LOGE("registerConnection rejected: %s (retry=%d, after %lld ms)", r.cause, r.should_retry, ms);
            t->retry_after_ms = (uint32_t)ms;
            t->should_retry = r.should_retry;
            fail(t, r.should_retry ? CFT_ERR_REGISTER : CFT_ERR_FATAL);
            return false;
        }
        char uuid[37];
        const uint8_t *u = r.conn_uuid;
        snprintf(uuid, sizeof(uuid), "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", u[0], u[1],
                 u[2], u[3], u[4], u[5], u[6], u[7], u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
        CFT_LOGI("registered connection %s at %s%s", uuid, r.location,
                 r.remotely_managed ? " (remotely managed)" : "");
        t->rpc = RPC_REGISTERED;
        t->attempts = 0;
        t->retry_after_ms = 0;
        break;
    }

    case Q_UNREGISTER:
        if (t->rpc != RPC_UNREGISTER_SENT) {
            CFT_LOGW("unexpected unregister return in rpc state %d", (int)t->rpc);
            return false;
        }
        rpc_send(t, buf, cft_rpc_finish(buf, buf_len, Q_UNREGISTER, true));
        CFT_LOGI("unregistered from edge");
        t->rpc = RPC_DONE;
        break;

    default:
        CFT_LOGW("return for unknown question %u", (unsigned)msg->id);
    }
    return false;
}

static CFT_NOINLINE bool handle_rpc(cft_tunnel_t *t, const cft_capr_msg_t *m) {
    cft_rpc_msg_t msg;
    uint8_t buf[128];
    if (!cft_rpc_parse(m, &msg)) {
        CFT_LOGW("unparseable rpc message");
        return false;
    }
    switch (msg.which) {
    case CFT_MSG_RETURN:
        return handle_return(t, &msg, buf, sizeof(buf));
    case CFT_MSG_ABORT:
        CFT_LOGE("edge aborted rpc: %s", msg.reason);
        fail(t, CFT_ERR_PROTOCOL);
        break;
    case CFT_MSG_CALL:
    case CFT_MSG_BOOTSTRAP:
        CFT_LOGW("edge sent rpc %s, not implemented", msg.which == CFT_MSG_CALL ? "call" : "bootstrap");
        rpc_send(t, buf, cft_rpc_return_exception(buf, sizeof(buf), msg.id, "not implemented by cftunnel"));
        break;
    case CFT_MSG_UNIMPLEMENTED:
        CFT_LOGW("edge does not understand one of our messages");
        break;
    default:
        CFT_LOGD("ignoring rpc message type %u", msg.which);
    }
    return false;
}

static void ctrl_recv(cft_tunnel_t *t, const uint8_t *data, size_t len) {
    if (t->fatal) return;
    if (t->ctrl_in.len > CTRL_IN_MAX || len > CTRL_IN_MAX - t->ctrl_in.len || !buf_append(&t->ctrl_in, data, len)) {
        fail(t, CFT_ERR_PROTOCOL);
        return;
    }
    while (!t->fatal) {
        cft_capr_msg_t m;
        long n = cft_capr_frame(t->ctrl_in.p, t->ctrl_in.len, &m);
        if (n == 0) break;
        if (n < 0) {
            CFT_LOGE("malformed capnp frame on control stream");
            fail(t, CFT_ERR_PROTOCOL);
            return;
        }
        /* Run send_register() after handle_rpc()'s stack frame unwinds so their buffers do not overlap. */
        if (handle_rpc(t, &m)) send_register(t);
        memmove(t->ctrl_in.p, t->ctrl_in.p + n, t->ctrl_in.len - (size_t)n);
        t->ctrl_in.len -= (size_t)n;
    }
}

static nghttp2_ssize ctrl_read_cb(nghttp2_session *h2, int32_t id, uint8_t *out, size_t len, uint32_t *flags,
                                  nghttp2_data_source *src, void *ud) {
    (void)h2; (void)id; (void)flags; (void)ud;
    cft_tunnel_t *t = src->ptr;
    size_t avail = t->ctrl_out.len - t->ctrl_out_sent;
    if (!avail) return NGHTTP2_ERR_DEFERRED;
    if (len > avail) len = avail;
    memcpy(out, t->ctrl_out.p + t->ctrl_out_sent, len);
    mbedtls_platform_zeroize(t->ctrl_out.p + t->ctrl_out_sent, len);
    t->ctrl_out_sent += len;
    if (t->ctrl_out_sent == t->ctrl_out.len) t->ctrl_out.len = t->ctrl_out_sent = 0;
    return (nghttp2_ssize)len;
}

static void start_control(cft_tunnel_t *t, stream_t *s) {
    if (t->ctrl_stream > 0) {
        CFT_LOGW("second control stream, refusing");
        nghttp2_submit_rst_stream(t->h2, NGHTTP2_FLAG_NONE, s->id, NGHTTP2_REFUSED_STREAM);
        return;
    }
    t->ctrl_stream = s->id;
    nghttp2_nv nva[] = {{(uint8_t *)":status", (uint8_t *)"200", 7, 3, NGHTTP2_NV_FLAG_NONE}};
    nghttp2_data_provider2 dp = {.source.ptr = t, .read_callback = ctrl_read_cb};
    if (nghttp2_submit_response2(t->h2, s->id, nva, 1, &dp) != 0) {
        CFT_LOGE("cannot answer the control stream");
        fail(t, CFT_ERR_NOMEM);
        return;
    }

    uint8_t buf[128];
    rpc_send(t, buf, cft_rpc_bootstrap(buf, sizeof(buf), Q_BOOTSTRAP));
    t->rpc = RPC_BOOTSTRAP_SENT;
    CFT_LOGD("control stream %d open, bootstrapping", (int)s->id);
}

/* ------------------------------------------------------------ http streams */

static nghttp2_ssize body_read_cb(nghttp2_session *h2, int32_t id, uint8_t *out, size_t len, uint32_t *flags,
                                  nghttp2_data_source *src, void *ud) {
    (void)h2; (void)id; (void)ud;
    stream_t *s = src->ptr;
    if (s->res.read_fn) { /* streaming body */
        if (s->res.clen >= 0) {
            uint64_t clen = (uint64_t)s->res.clen;
            uint64_t rem = clen > s->sent ? clen - s->sent : 0;
            if (rem == 0) {
                *flags |= NGHTTP2_DATA_FLAG_EOF;
                res_stream_done(&s->res);
                return 0;
            }
            if ((uint64_t)len > rem) len = (size_t)rem;
        }
        int n = s->res.read_fn(s->res.ctx, out, len);
        if (n > 0 && (size_t)n <= len) {
            s->sent += (uint64_t)(size_t)n;
            /* When Content-Length is known, set END_STREAM on the final DATA frame instead of sending a trailing
             * 0-byte DATA frame. Otherwise the edge finishes the stream on byte Content-Length (RST_STREAM CANCEL)
             * and closes the connection if the trailing 0-byte frame races behind it. */
            if (s->res.clen >= 0 && s->sent >= (uint64_t)s->res.clen) {
                *flags |= NGHTTP2_DATA_FLAG_EOF;
                res_stream_done(&s->res);
            }
            return n;
        }
        if (n == 0) {
            if (s->res.clen >= 0 && s->sent < (uint64_t)s->res.clen) {
                CFT_LOGW("stream %d: body read_fn ended early (%llu/%lld bytes), resetting",
                         (int)s->id, (unsigned long long)s->sent, s->res.clen);
                res_stream_done(&s->res);
                return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
            }
            *flags |= NGHTTP2_DATA_FLAG_EOF;
            res_stream_done(&s->res);
            return 0;
        }
        if (n == CFT_AGAIN) {
            s->waiting = true;
            return NGHTTP2_ERR_DEFERRED;
        }
        CFT_LOGW("stream %d: body read_fn failed (%d), resetting", (int)s->id, n);
        res_stream_done(&s->res);
        return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }
    size_t sent = (size_t)s->sent;
    size_t avail = s->res.body.len - sent;
    if (len > avail) len = avail;
    memcpy(out, s->res.body.p + sent, len);
    s->sent += len;
    if (s->sent == (uint64_t)s->res.body.len) *flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)len;
}

#define NV(n, v) {(uint8_t *)(n), (uint8_t *)(v), strlen(n), strlen(v), NGHTTP2_NV_FLAG_NONE}

/* Exact length of unpadded base64 for n bytes. */
static size_t b64_len(size_t n) { return (n * 4 + 2) / 3; }

/* Serialize user headers as "b64(name):b64(value);..." (raw std base64). `clen` (may be NULL) is appended once. */
static char *serialize_headers(const cft_response_t *res, const char *clen) {
    size_t cap = 1;
    for (size_t i = 0; i < res->nhdrs; i++)
        cap += b64_len(strlen(res->hdrs[i].name)) + b64_len(strlen(res->hdrs[i].value)) + 2;
    if (clen) cap += b64_len(14) + b64_len(strlen(clen)) + 2;
    char *out = malloc(cap);
    if (!out) return NULL;
    size_t o = 0;
    for (size_t i = 0; i <= res->nhdrs; i++) {
        const char *name, *value;
        if (i < res->nhdrs) {
            name = res->hdrs[i].name;
            value = res->hdrs[i].value;
        } else if (clen) {
            name = "Content-Length";
            value = clen;
        } else {
            break;
        }
        if (o) out[o++] = ';';
        long a = cft_b64_encode_raw((const uint8_t *)name, strlen(name), out + o, cap - o);
        if (a < 0) goto err;
        o += (size_t)a;
        out[o++] = ':';
        a = cft_b64_encode_raw((const uint8_t *)value, strlen(value), out + o, cap - o);
        if (a < 0) goto err;
        o += (size_t)a;
    }
    out[o] = 0;
    return out;
err:
    free(out);
    return NULL;
}

/* Answer a stream with an internal error because we could not produce the response. */
static void reset_stream(cft_tunnel_t *t, stream_t *s) {
    nghttp2_submit_rst_stream(t->h2, NGHTTP2_FLAG_NONE, s->id, NGHTTP2_INTERNAL_ERROR);
    res_stream_done(&s->res);
}

static void submit_response(cft_tunnel_t *t, stream_t *s, const char *meta_src) {
    char status[8], clen[24], meta[48];
    int code = s->res.status;
    if (code == 101) code = 200; /* HTTP/2 has no 101 (cloudflared maps it the same way) */
    if (code < 200 || code > 599) code = 500;
    bool head = s->req.method && strcmp(s->req.method, "HEAD") == 0;
    bool no_body = head || code == 204 || code == 304;
    bool streamed = s->res.read_fn != NULL;

    /* Exactly one Content-Length: the handler's (validated when set), else the buffered body length. */
    bool have_clen = false;
    if (code != 204 && code != 304) {
        if (s->res.clen >= 0 && !streamed && !head && (uint64_t)s->res.clen != (uint64_t)s->res.body.len) {
            CFT_LOGW("handler Content-Length %lld != body length %zu, using the latter", s->res.clen, s->res.body.len);
            s->res.clen = -1;
        }
        if (s->res.clen >= 0) {
            snprintf(clen, sizeof(clen), "%lld", s->res.clen);
            have_clen = true;
        } else if (!streamed) {
            snprintf(clen, sizeof(clen), "%zu", s->res.body.len);
            have_clen = true;
        }
    }
    snprintf(status, sizeof(status), "%d", code);
    snprintf(meta, sizeof(meta), "{\"src\":\"%s\"}", meta_src);
    char *ser = serialize_headers(&s->res, have_clen ? clen : NULL);
    if (!ser) {
        reset_stream(t, s);
        return;
    }
    nghttp2_nv nva[5];
    size_t n = 0;
    nva[n++] = (nghttp2_nv)NV(":status", status);
    if (have_clen) nva[n++] = (nghttp2_nv)NV("content-length", clen);
    nva[n++] = (nghttp2_nv)NV("cf-cloudflared-response-meta", meta);
    nva[n++] = (nghttp2_nv)NV("cf-cloudflared-response-headers", ser);
    nghttp2_data_provider2 dp = {.source.ptr = s, .read_callback = body_read_cb};
    bool body = !no_body && s->res.clen != 0 && (streamed || s->res.body.len > 0);
    if (!body) res_stream_done(&s->res); /* streaming body that is never read */
    int rc = nghttp2_submit_response2(t->h2, s->id, nva, n, body ? &dp : NULL);
    free(ser); /* nghttp2 copies header name/value pairs */
    if (rc != 0) {
        CFT_LOGE("stream %d: cannot submit response: %s", (int)s->id, nghttp2_strerror(rc));
        reset_stream(t, s);
    }
}

static nghttp2_ssize ws_read_cb(nghttp2_session *h2, int32_t id, uint8_t *out, size_t len, uint32_t *flags,
                                nghttp2_data_source *src, void *ud) {
    (void)h2; (void)id; (void)ud;
    cft_ws_t *ws = src->ptr;
    cft_lock();
    size_t avail = ws->out.len - ws->out_sent;
    if (avail == 0) {
        bool eof = ws->eof;
        cft_unlock();
        if (eof) {
            *flags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        return NGHTTP2_ERR_DEFERRED;
    }
    if (len > avail) len = avail;
    memcpy(out, ws->out.p + ws->out_sent, len);
    ws->out_sent += len;
    if (ws->out_sent == ws->out.len) ws->out.len = ws->out_sent = 0;
    bool done = (ws->out.len == ws->out_sent) && ws->eof;
    cft_unlock();
    if (done) *flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)len;
}

static void start_websocket(cft_tunnel_t *t, stream_t *s) {
    if (!t->cfg.ws_open) {
        CFT_LOGW("websocket request for %s: no ws_open handler configured", s->req.path ? s->req.path : "?");
        s->res.status = 502;
        submit_response(t, s, "cloudflared");
        return;
    }
    cft_ws_t *ws = calloc(1, sizeof(*ws));
    if (!ws) {
        reset_stream(t, s);
        return;
    }
    ws->refs = 1;
    s->ws = ws;
    s->res.status = 502;
    void *ctx = t->cfg.ws_open(ws, &s->req, &s->res, t->cfg.user);
    if (!ctx) {
        s->ws = NULL;
        cft_lock();
        ws->closed = true;
        cft_unlock();
        ws_unref(ws);
        submit_response(t, s, s->res.status == 502 ? "cloudflared" : "origin");
        return;
    }
    ws->ws_ctx = ctx;
    s->res.status = 200;
    s->res.clen = -1;
    char *ser = serialize_headers(&s->res, NULL);
    if (!ser) {
        reset_stream(t, s);
        return;
    }
    nghttp2_nv nva[] = {
        NV(":status", "200"),
        NV("cf-cloudflared-response-meta", "{\"src\":\"origin\"}"),
        NV("cf-cloudflared-response-headers", ser),
    };
    nghttp2_data_provider2 dp = {.source.ptr = ws, .read_callback = ws_read_cb};
    int rc = nghttp2_submit_response2(t->h2, s->id, nva, 3, &dp);
    free(ser);
    if (rc != 0) {
        CFT_LOGE("stream %d: cannot submit websocket response: %s", (int)s->id, nghttp2_strerror(rc));
        reset_stream(t, s);
    }
}

static bool is_json_ws(char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

/* Find the top-level "version" number in the (prefix of a) config push {"version":N,"config":{...}}. */
static bool config_version(const char *js, size_t n, long *version) {
    int depth = 0;
    for (size_t i = 0; i < n; i++) {
        char c = js[i];
        if (c == '{' || c == '[') depth++;
        else if (c == '}' || c == ']') depth--;
        else if (c == '"') {
            size_t j = i + 1;
            while (j < n && js[j] != '"') j += js[j] == '\\' ? 2 : 1;
            if (j >= n) return false;
            if (depth == 1 && j - i - 1 == 7 && memcmp(js + i + 1, "version", 7) == 0) {
                size_t k = j + 1;
                while (k < n && is_json_ws(js[k])) k++;
                if (k < n && js[k] == ':') {
                    k++;
                    while (k < n && is_json_ws(js[k])) k++;
                    char num[16];
                    size_t m = 0;
                    while (k + m < n && m < sizeof(num) - 1 && ((js[k + m] >= '0' && js[k + m] <= '9') || js[k + m] == '-')) {
                        num[m] = js[k + m];
                        m++;
                    }
                    if (!m) return false;
                    num[m] = 0;
                    *version = strtol(num, NULL, 10);
                    return true;
                }
            }
            i = j;
        }
    }
    return false;
}

static void handle_config(cft_tunnel_t *t, stream_t *s) {
    /* Body: {"version": N, "config": {...}}. We have no ingress rules to apply; just ack the version. */
    long version = 0;
    if (!config_version((const char *)s->req.body.p, s->req.body.len, &version)) {
        CFT_LOGW("config push without a readable top-level version in the first %d bytes", CONFIG_SCAN_MAX);
        s->res.status = 400;
        cft_res_print(&s->res, "cftunnel: cannot read configuration version\n");
        submit_response(t, s, "cloudflared");
        return;
    }
    CFT_LOGI("edge pushed remote configuration version %ld (ignored, all requests go to the handler)", version);
    char body[80];
    int n = snprintf(body, sizeof(body), "{\"lastAppliedVersion\":%ld,\"err\":null}", version);
    cft_res_header(&s->res, "Content-Type", "application/json");
    cft_res_write(&s->res, body, (size_t)n);
    submit_response(t, s, "cloudflared");
}

static void dispatch(cft_tunnel_t *t, stream_t *s) {
    if (s->req.oom || s->req.body_aborted) return; /* the stream was reset: never run a handler on a truncated/aborted body */
    if (s->req.too_many_headers) {
        CFT_LOGW("stream %d: too many request headers (> %d), returning 431", (int)s->id, MAX_REQ_HEADERS);
        s->res.status = 431;
        cft_res_print(&s->res, "request header fields too large\n");
        submit_response(t, s, s->type == ST_HTTP ? "origin" : "cloudflared");
        return;
    }
    switch (s->type) {
    case ST_CONFIG:
        handle_config(t, s);
        return;
    case ST_HTTP:
        CFT_LOGI("%s %s%s", s->req.method ? s->req.method : "?", s->req.authority ? s->req.authority : "",
                 s->req.path ? s->req.path : "");
        if (s->req.too_large) {
            s->res.status = 413;
            cft_res_print(&s->res, "request body too large\n");
        } else if (t->cfg.handler) {
            uint32_t t0 = cft_now_ms();
            s->res.tun = t;
            s->res.deferrable = true;
            t->cfg.handler(&s->req, &s->res, t->cfg.user);
            s->res.deferrable = false;
            s->res.tun = NULL;
            uint32_t took = cft_now_ms() - t0;
            if (took > SLOW_HANDLER_MS)
                CFT_LOGW("handler for %s took %u ms and blocked the tunnel; use cft_res_defer()/cft_res_stream()",
                         s->req.path ? s->req.path : "?", (unsigned)took);
        } else {
            s->res.status = 404;
        }
        if (s->res.defer) { /* answered later by cft_deferred_complete() */
            s->defer = s->res.defer;
            s->res.defer = NULL;
            return;
        }
        submit_response(t, s, "origin");
        return;
    default:
        return;
    }
}

/* Release handles that were completed after their stream vanished (cleanup callbacks run here, in the tunnel task). */
static void drain_gone(cft_tunnel_t *t) {
    cft_lock();
    cft_deferred_t *g = t->gone;
    t->gone = NULL;
    cft_unlock();
    while (g) {
        cft_deferred_t *n = g->next;
        res_free(&g->res);
        free(g);
        g = n;
    }
}

/* Per loop iteration: pick up completed deferred responses; on ticks re-poll streams whose body had no data. */
static void poll_streams(cft_tunnel_t *t, bool tick) {
    drain_gone(t);
    for (stream_t *s = t->streams, *next; s; s = next) {
        next = s->next;
        if (s->ws) {
            bool resume = false;
            cft_lock();
            if (s->ws->dirty) {
                s->ws->dirty = false;
                resume = true;
            }
            cft_unlock();
            if (resume) nghttp2_session_resume_data(t->h2, s->id);
        } else if (s->defer) {
            cft_deferred_t *d = s->defer;
            cft_response_t r;
            bool take = false, last = false;
            cft_lock();
            if (d->ready) {
                r = d->res;
                memset(&d->res, 0, sizeof(d->res));
                d->ready = false;
                take = true;
                last = --d->refs == 0; /* the completer already dropped its reference */
                if (last) defer_unlink(d);
            }
            cft_unlock();
            if (!take) continue;
            if (last) free(d);
            s->defer = NULL;
            res_free(&s->res);
            s->res = r;
            submit_response(t, s, "origin");
        } else if (tick && s->waiting) {
            s->waiting = false;
            nghttp2_session_resume_data(t->h2, s->id);
        }
    }
}

/* -------------------------------------------------------- nghttp2 callbacks */

/* Socket send that remembers errno: on a blocking socket mbedtls_net_send reports an SO_SNDTIMEO expiry as the generic
 * MBEDTLS_ERR_NET_SEND_FAILED, so the cause is only visible in errno. */
static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    cft_tunnel_t *t = ctx;
#ifdef MSG_NOSIGNAL
    ssize_t rc = send(t->net.fd, buf, len, MSG_NOSIGNAL);
    if (rc < 0) {
        t->send_errno = errno;
        if (errno == EPIPE || errno == ECONNRESET) return MBEDTLS_ERR_NET_CONN_RESET;
        if (errno == EINTR) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return (int)rc;
#else
    int rc = mbedtls_net_send(&t->net, buf, len);
    if (rc < 0) t->send_errno = errno;
    return rc;
#endif
}

static int bio_recv_timeout(void *ctx, unsigned char *buf, size_t len, uint32_t timeout) {
    cft_tunnel_t *t = ctx;
    return mbedtls_net_recv_timeout(&t->net, buf, len, timeout);
}

static bool past(uint32_t deadline) { return (int32_t)(cft_now_ms() - deadline) > 0; }

static nghttp2_ssize send_cb(nghttp2_session *h2, const uint8_t *data, size_t len, int flags, void *ud) {
    (void)h2; (void)flags;
    cft_tunnel_t *t = ud;
    if (t->sent_iter >= t->cfg.send_budget_bytes) { /* budget used up: let the loop serve incoming frames (PING acks) first */
        t->budget_hit = true;
        return NGHTTP2_ERR_WOULDBLOCK;
    }
    uint32_t deadline = cft_now_ms() + t->cfg.send_timeout_ms;
    for (;;) {
        t->send_errno = 0;
        int rc = mbedtls_ssl_write(&t->ssl, data, len);
        if (rc >= 0) {
            t->sent_iter += (size_t)rc;
            return rc;
        }
        if (rc == MBEDTLS_ERR_SSL_WANT_READ) return NGHTTP2_ERR_WOULDBLOCK;
        if (rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            /* Blocking socket: this is EINTR (a signal). mbedTLS wants the identical write again, so retry here. */
            if (!t->stopping && atomic_load_explicit(&t->stop_requested, memory_order_acquire)) {
                CFT_LOGW("stop requested while a send was blocked: closing without unregistering");
                fail(t, RC_STOPPED);
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            if (past(deadline)) {
                CFT_LOGE("send to edge stalled for %u ms", (unsigned)t->cfg.send_timeout_ms);
                fail(t, CFT_ERR_TIMEOUT);
                return NGHTTP2_ERR_CALLBACK_FAILURE;
            }
            continue;
        }
        if (rc == MBEDTLS_ERR_NET_SEND_FAILED && (t->send_errno == EAGAIN || t->send_errno == EWOULDBLOCK)) {
            CFT_LOGE("send to edge stalled (SO_SNDTIMEO %u ms expired)", (unsigned)t->cfg.send_timeout_ms);
            fail(t, CFT_ERR_TIMEOUT);
            return NGHTTP2_ERR_CALLBACK_FAILURE;
        }
        log_mbedtls("tls write", rc);
        return NGHTTP2_ERR_CALLBACK_FAILURE;
    }
}

static int on_begin_headers(nghttp2_session *h2, const nghttp2_frame *frame, void *ud) {
    cft_tunnel_t *t = ud;
    if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST) return 0;
    stream_t *s = stream_new(t, frame->hd.stream_id);
    if (!s) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE; /* resets only this stream */
    nghttp2_session_set_stream_user_data(h2, frame->hd.stream_id, s);
    return 0;
}

static int on_header(nghttp2_session *h2, const nghttp2_frame *frame, const uint8_t *name, size_t namelen,
                     const uint8_t *value, size_t valuelen, uint8_t flags, void *ud) {
    (void)flags; (void)ud;
    if (frame->hd.type != NGHTTP2_HEADERS || frame->headers.cat != NGHTTP2_HCAT_REQUEST) return 0;
    stream_t *s = nghttp2_session_get_stream_user_data(h2, frame->hd.stream_id);
    if (!s) return 0;
#define IS(lit) (namelen == sizeof(lit) - 1 && memcmp(name, lit, namelen) == 0)
#define VAL_IS(lit) (valuelen == sizeof(lit) - 1 && memcmp(value, lit, valuelen) == 0)
    if (IS(":method")) {
        free(s->req.method);
        s->req.method = dup_n(value, valuelen);
        if (!s->req.method) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    } else if (IS(":path")) {
        free(s->req.path);
        s->req.path = dup_n(value, valuelen);
        if (!s->req.path) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    } else if (IS(":authority")) {
        free(s->req.authority);
        s->req.authority = dup_n(value, valuelen);
        if (!s->req.authority) return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    } else if (IS("cf-cloudflared-proxy-connection-upgrade")) {
        if (VAL_IS("control-stream")) s->type = ST_CONTROL;
        else if (VAL_IS("update-configuration")) s->type = ST_CONFIG;
        else if (VAL_IS("websocket")) s->type = ST_WEBSOCKET;
    } else if (IS("cf-cloudflared-proxy-src")) {
        s->type = ST_TCP;
    } else if (name[0] != ':') {
        if (s->req.nhdrs >= MAX_REQ_HEADERS) {
            s->req.too_many_headers = true;
            return 0;
        }
        hdr_t *h = &s->req.hdrs[s->req.nhdrs];
        h->name = dup_n(name, namelen);
        h->value = h->name ? dup_n(value, valuelen) : NULL;
        if (!h->value) {
            free(h->name);
            h->name = NULL;
            return NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
        }
        s->req.nhdrs++;
    }
#undef IS
#undef VAL_IS
    return 0;
}

static int on_frame_recv(nghttp2_session *h2, const nghttp2_frame *frame, void *ud) {
    cft_tunnel_t *t = ud;
    if (frame->hd.type == NGHTTP2_WINDOW_UPDATE && frame->hd.stream_id == 0) {
        int32_t w = nghttp2_session_get_remote_window_size(h2);
        if (w > t->cwin_max) t->cwin_max = w;
        if (!t->cwin_logged) {
            t->cwin_logged = true;
            CFT_LOGD("edge connection-level window: +%d bytes, now %d", (int)frame->window_update.window_size_increment, (int)w);
        }
        return 0;
    }
    if (frame->hd.type == NGHTTP2_GOAWAY) {
        uint32_t ec = frame->goaway.error_code;
        if (t->stopping) {
            CFT_LOGD("edge sent GOAWAY (h2 error %u) while stopping", (unsigned)ec);
        } else if (ec == NGHTTP2_NO_ERROR && t->rpc == RPC_REGISTERED) {
            if (!t->draining) {
                CFT_LOGW("edge sent GOAWAY: draining, will reconnect");
                t->draining = true;
                t->drain_deadline = cft_now_ms() + t->cfg.drain_timeout_ms;
            }
        } else {
            CFT_LOGE("edge sent GOAWAY (h2 error %u)%s: treating it as an error", (unsigned)ec,
                     t->rpc == RPC_REGISTERED ? "" : " before registration");
            fail(t, CFT_ERR_CLOSED);
        }
        return 0;
    }
    stream_t *s = nghttp2_session_get_stream_user_data(h2, frame->hd.stream_id);
    if (!s) return 0;
    bool end = frame->hd.flags & NGHTTP2_FLAG_END_STREAM;

    if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        if (s->req.too_many_headers) {
            if (s->type == ST_TCP) {
                nghttp2_submit_rst_stream(h2, NGHTTP2_FLAG_NONE, s->id, NGHTTP2_REFUSED_STREAM);
            } else {
                dispatch(t, s);
            }
            return 0;
        }
        switch (s->type) {
        case ST_CONTROL:
            start_control(t, s);
            return 0;
        case ST_WEBSOCKET:
            start_websocket(t, s);
            break;
        case ST_TCP:
            nghttp2_submit_rst_stream(h2, NGHTTP2_FLAG_NONE, s->id, NGHTTP2_REFUSED_STREAM);
            return 0;
        case ST_HTTP:
            if (!end && t->cfg.req_body_begin && t->cfg.req_body_chunk) {
                s->req.body_ctx = t->cfg.req_body_begin(&s->req, t->cfg.user);
            }
            break;
        default:
            break;
        }
    }
    if ((frame->hd.type == NGHTTP2_HEADERS || frame->hd.type == NGHTTP2_DATA) && end) {
        if (s->req.too_many_headers) return 0; /* already rejected on HCAT_REQUEST */
        if (s->type == ST_WEBSOCKET) {
            if (s->ws) {
                cft_lock();
                s->ws->eof = true;
                s->ws->dirty = true;
                cft_unlock();
                nghttp2_session_resume_data(h2, s->id);
            }
        } else {
            dispatch(t, s);
        }
    }
    return 0;
}

/* nghttp2 ignores TEMPORAL_CALLBACK_FAILURE from the data chunk callback, so reset the stream ourselves. */
static int body_oom(nghttp2_session *h2, stream_t *s) {
    CFT_LOGE("out of memory buffering the body of stream %d: resetting it", (int)s->id);
    s->req.oom = true;
    buf_free(&s->req.body);
    nghttp2_submit_rst_stream(h2, NGHTTP2_FLAG_NONE, s->id, NGHTTP2_INTERNAL_ERROR);
    return 0;
}

static int on_data_chunk(nghttp2_session *h2, uint8_t flags, int32_t id, const uint8_t *data, size_t len, void *ud) {
    (void)flags;
    cft_tunnel_t *t = ud;
    if (id == t->ctrl_stream) {
        ctrl_recv(t, data, len);
        return 0;
    }
    stream_t *s = nghttp2_session_get_stream_user_data(h2, id);
    if (!s) return 0;
    if (s->req.oom || s->req.too_many_headers) return 0;
    if (s->type == ST_WEBSOCKET) {
        if (s->ws && t->cfg.ws_data && len > 0) t->cfg.ws_data(s->ws, s->ws->ws_ctx, data, len);
        return 0;
    }
    if (s->type == ST_CONFIG) { /* keep only the prefix, the rest of a (possibly large) config push is dropped */
        if (s->req.body.len < CONFIG_SCAN_MAX) {
            size_t take = CONFIG_SCAN_MAX - s->req.body.len;
            if (take > len) take = len;
            if (!buf_append(&s->req.body, data, take)) return body_oom(h2, s);
        }
        return 0;
    }
    if (s->type == ST_HTTP && s->req.body_ctx != NULL) {
        if (s->req.body_aborted) return 0;
        if (len > 0) {
            int rc = t->cfg.req_body_chunk(s->req.body_ctx, data, len);
            if (rc < 0) {
                s->req.body_aborted = true;
                nghttp2_submit_rst_stream(h2, NGHTTP2_FLAG_NONE, s->id, NGHTTP2_INTERNAL_ERROR);
                return 0;
            }
        }
        return 0;
    }
    if (s->req.too_large) return 0;
    if (s->req.body.len > s->max_body || len > s->max_body - s->req.body.len) {
        s->req.too_large = true;
        buf_free(&s->req.body);
        return 0;
    }
    return buf_append(&s->req.body, data, len) ? 0 : body_oom(h2, s);
}

static int on_stream_close(nghttp2_session *h2, int32_t id, uint32_t error_code, void *ud) {
    cft_tunnel_t *t = ud;
    CFT_LOGD("stream %d closed (h2 error %u)", (int)id, (unsigned)error_code);
    if (id == t->ctrl_stream) {
        t->ctrl_stream = -1;
        if (!t->stopping && !t->draining) {
            CFT_LOGW("edge closed the control stream (h2 error %u)", (unsigned)error_code);
            fail(t, CFT_ERR_CLOSED);
        }
    }
    stream_t *s = nghttp2_session_get_stream_user_data(h2, id);
    if (s) stream_free(t, s);
    return 0;
}

/* --------------------------------------------------------------- lifecycle */

/* Edge host for the next connection. With the default host the library alternates between the two regions like
 * cloudflared does; a host set by the caller (or by Kconfig to something else) is used as is. */
static const char *edge_host_now(const cft_tunnel_t *t) {
    if (!t->region_failover) return t->cfg.edge_host;
    return t->region ? REGION2_EDGE : REGION1_EDGE;
}

/* Called at the end of every run: a failed or errored run moves to the other region, a clean end
 * (stop, CFT_DRAINED) stays. The run that registered successfully and then lost its connection also counts as
 * errored: its region just stopped answering. */
static void region_after_run(cft_tunnel_t *t, int rc) {
    if (t->region_failover && rc < 0) t->region ^= 1;
}

static char *dup_str(const char *s) { return s ? strdup(s) : NULL; }

cft_tunnel_t *cft_tunnel_new(const cft_config_t *cfg) {
    if (!cfg) return NULL;
    cft_tunnel_t *t = calloc(1, sizeof(*t));
    if (!t) return NULL;
    atomic_init(&t->stop_requested, 0);
    t->cfg = *cfg;
    t->own_host = dup_str(cfg->edge_host ? cfg->edge_host : DEFAULT_EDGE);
    t->own_version = dup_str(cfg->client_version ? cfg->client_version : DEFAULT_VERSION);
    t->own_arch = dup_str(cfg->client_arch ? cfg->client_arch : DEFAULT_ARCH);
    if (!t->own_host || !t->own_version || !t->own_arch) {
        free(t->own_host);
        free(t->own_version);
        free(t->own_arch);
        free(t);
        return NULL;
    }
    t->region_failover = !cfg->edge_host && strcmp(t->own_host, REGION1_EDGE) == 0;
    if (t->region_failover) t->region = t->cfg.conn_index & 1;
    t->cfg.edge_host = t->own_host; /* the caller's strings are not referenced after this call */
    t->cfg.client_version = t->own_version;
    t->cfg.client_arch = t->own_arch;
    t->cfg.token = NULL;
    if (!t->cfg.edge_port) t->cfg.edge_port = DEFAULT_PORT;
    if (!t->cfg.max_request_body) t->cfg.max_request_body = DEFAULT_MAX_BODY;
    if (!t->cfg.max_streams) t->cfg.max_streams = DEFAULT_MAX_STREAMS;
    if (!t->cfg.idle_timeout_ms) t->cfg.idle_timeout_ms = DEFAULT_IDLE_MS;
    if (!t->cfg.handshake_timeout_ms) t->cfg.handshake_timeout_ms = DEFAULT_HANDSHAKE_MS;
    if (!t->cfg.send_timeout_ms) t->cfg.send_timeout_ms = DEFAULT_SEND_MS;
    if (!t->cfg.drain_timeout_ms) t->cfg.drain_timeout_ms = DEFAULT_DRAIN_MS;
    if (!t->cfg.register_timeout_ms) t->cfg.register_timeout_ms = DEFAULT_REGISTER_MS;
    if (!t->cfg.send_budget_bytes) t->cfg.send_budget_bytes = DEFAULT_SEND_BUDGET;
    t->cfg.connector_id = NULL;
    t->should_retry = true;
    t->retry_after_ms = 0;

#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_entropy_init(&t->entropy);
    mbedtls_ctr_drbg_init(&t->drbg);
#endif
    mbedtls_x509_crt_init(&t->ca);
    if (!cfg->token || !cft_token_parse(cfg->token, &t->tok)) {
        CFT_LOGE("invalid tunnel token");
        cft_tunnel_free(t);
        return NULL;
    }

#if defined(MBEDTLS_PSA_CRYPTO_C) || MBEDTLS_VERSION_MAJOR >= 4
    psa_status_t ps = psa_crypto_init(); /* required for TLS 1.3 in mbedTLS 3.x and RNG/TLS in 4.x */
    if (ps != PSA_SUCCESS) {
        CFT_LOGE("psa_crypto_init failed: %d", (int)ps);
        cft_tunnel_free(t);
        return NULL;
    }
#endif
#if MBEDTLS_VERSION_MAJOR < 4
    int rc = mbedtls_ctr_drbg_seed(&t->drbg, mbedtls_entropy_func, &t->entropy, (const uint8_t *)"cftunnel", 8);
    if (rc == 0)
        rc = mbedtls_x509_crt_parse(&t->ca, (const uint8_t *)CFT_CLOUDFLARE_CA_PEM, sizeof(CFT_CLOUDFLARE_CA_PEM));
#else
    int rc = mbedtls_x509_crt_parse(&t->ca, (const uint8_t *)CFT_CLOUDFLARE_CA_PEM, sizeof(CFT_CLOUDFLARE_CA_PEM));
#endif
    if (rc != 0) {
        log_mbedtls("init", rc);
        cft_tunnel_free(t);
        return NULL;
    }
    if (cfg->connector_id) {
        memcpy(t->connector_id, cfg->connector_id, 16);
    } else {
#if MBEDTLS_VERSION_MAJOR < 4
        int rrc = mbedtls_ctr_drbg_random(&t->drbg, t->connector_id, 16);
        if (rrc != 0) {
            log_mbedtls("ctr_drbg_random", rrc);
            cft_tunnel_free(t);
            return NULL;
        }
#else
        psa_status_t rps = psa_generate_random(t->connector_id, 16);
        if (rps != PSA_SUCCESS) {
            CFT_LOGE("psa_generate_random failed: %d", (int)rps);
            cft_tunnel_free(t);
            return NULL;
        }
#endif
        t->connector_id[6] = (t->connector_id[6] & 0x0f) | 0x40; /* UUIDv4 */
        t->connector_id[8] = (t->connector_id[8] & 0x3f) | 0x80;
    }
    return t;
}

void cft_tunnel_free(cft_tunnel_t *t) {
    if (!t) return;
    /* Detach outstanding deferred handles (they stay valid, but their completion now releases them on the caller's thread). */
    cft_lock();
    for (cft_deferred_t *d = t->defers, *n; d; d = n) {
        n = d->next;
        d->tun = NULL;
        d->next = d->prev = NULL;
    }
    t->defers = NULL;
    cft_unlock();
    drain_gone(t);
    mbedtls_x509_crt_free(&t->ca);
#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_ctr_drbg_free(&t->drbg);
    mbedtls_entropy_free(&t->entropy);
#endif
    free(t->own_host);
    free(t->own_version);
    free(t->own_arch);
    buf_free(&t->ctrl_in);
    buf_free_zeroize(&t->ctrl_out);
    t->ctrl_out_sent = 0;
    mbedtls_platform_zeroize(&t->tok, sizeof(t->tok));
    free(t);
}

void cft_tunnel_stop(cft_tunnel_t *t) {
    if (!t) return;
    atomic_store_explicit(&t->stop_requested, 1, memory_order_release);
}

uint32_t cft_tunnel_retry_after_ms(const cft_tunnel_t *t) { return t ? t->retry_after_ms : 0; }
bool cft_tunnel_should_retry(const cft_tunnel_t *t) { return t ? t->should_retry : false; }

static void local_ip(cft_tunnel_t *t) {
    struct sockaddr_storage ss;
    socklen_t sl = sizeof(ss);
    t->origin_ip_len = 0;
    if (getsockname(t->net.fd, (struct sockaddr *)&ss, &sl) != 0) return;
    if (ss.ss_family == AF_INET) {
        memcpy(t->origin_ip, &((struct sockaddr_in *)&ss)->sin_addr, 4);
        t->origin_ip_len = 4;
    } else if (ss.ss_family == AF_INET6) {
        memcpy(t->origin_ip, &((struct sockaddr_in6 *)&ss)->sin6_addr, 16);
        t->origin_ip_len = 16;
    }
}

#define MIN_ADDR_CONNECT_MS 2500u

/*
 * Fair per-address connect budget from the remaining handshake budget.
 * The last entry (remaining_addrs <= 1) gets the full remaining budget.
 * Earlier entries get remaining_ms / remaining_addrs, with a 2500 ms floor
 * when remaining_ms exceeds that floor so multi-address lists do not starve
 * later entries or fail prematurely on slow networks.
 */
static uint32_t addr_connect_budget_ms(uint32_t remaining_ms, size_t remaining_addrs) {
    if (remaining_addrs <= 1) return remaining_ms;
    uint32_t share = remaining_ms / (uint32_t)remaining_addrs;
    if (remaining_ms > MIN_ADDR_CONNECT_MS && share < MIN_ADDR_CONNECT_MS) share = MIN_ADDR_CONNECT_MS;
    if (share == 0 && remaining_ms > 0) share = 1;
    return share;
}

/*
 * TCP connect with a deadline that also honours cft_tunnel_stop(). DNS resolution
 * (getaddrinfo) is blocking and not interruptible and not covered by the deadline, which is
 * stored in *deadline_out once DNS has answered. Returns 0, CFT_ERR_CONNECT,
 * CFT_ERR_TIMEOUT or RC_STOPPED; on success t->net.fd is a blocking socket.
 */
static int tcp_connect(cft_tunnel_t *t, uint32_t *deadline_out) {
    char port[8];
    snprintf(port, sizeof(port), "%u", t->cfg.edge_port);
    struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_protocol = IPPROTO_TCP};
    struct addrinfo *res = NULL;
    if (getaddrinfo(edge_host_now(t), port, &hints, &res) != 0 || !res) {
        CFT_LOGE("cannot resolve %s", edge_host_now(t));
        return CFT_ERR_CONNECT;
    }
    size_t remaining_addrs = 0;
    for (struct addrinfo *p = res; p; p = p->ai_next) remaining_addrs++;

    /* The connect + TLS budget starts once DNS has answered (the lookup itself is not bounded here). */
    uint32_t deadline = *deadline_out = cft_now_ms() + t->cfg.handshake_timeout_ms;
    int result = CFT_ERR_CONNECT;
    for (struct addrinfo *ai = res; ai && result == CFT_ERR_CONNECT; ai = ai->ai_next, remaining_addrs--) {
        if (atomic_load_explicit(&t->stop_requested, memory_order_acquire)) {
            result = RC_STOPPED;
            break;
        }
        uint32_t now = cft_now_ms();
        int32_t rem_ms = (int32_t)(deadline - now);
        if (rem_ms <= 0) {
            result = CFT_ERR_TIMEOUT;
            break;
        }
        uint32_t addr_budget = addr_connect_budget_ms((uint32_t)rem_ms, remaining_addrs);
        uint32_t addr_deadline = (ai->ai_next != NULL) ? (now + addr_budget) : deadline;

        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (fd >= FD_SETSIZE) {
            close(fd);
            continue;
        }
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
            CFT_LOGW("fcntl(O_NONBLOCK) failed: errno=%d", errno);
            close(fd);
            continue;
        }
        int crc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        bool ok = crc == 0;
        if (!ok && (errno == EINPROGRESS || errno == EWOULDBLOCK)) {
            for (;;) {
                if (!t->stopping && atomic_load_explicit(&t->stop_requested, memory_order_acquire)) {
                    result = RC_STOPPED;
                    break;
                }
                if (past(deadline)) {
                    result = CFT_ERR_TIMEOUT;
                    break;
                }
                if (ai->ai_next != NULL && past(addr_deadline)) {
                    CFT_LOGD("connect attempt timed out after %u ms, trying next address", (unsigned)addr_budget);
                    break;
                }
                fd_set wfds;
                FD_ZERO(&wfds);
                FD_SET(fd, &wfds);
                struct timeval tv = {.tv_sec = 0, .tv_usec = 100 * 1000};
                int sr = select(fd + 1, NULL, &wfds, NULL, &tv);
                if (sr < 0 && errno != EINTR) break;
                if (sr > 0) {
                    int err = 0;
                    socklen_t el = sizeof(err);
                    ok = getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0;
                    break;
                }
            }
        }
        if (!ok) {
            close(fd);
            if (result == RC_STOPPED || result == CFT_ERR_TIMEOUT) break;
            continue;
        }
        if (fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) < 0) {
            CFT_LOGW("fcntl(~O_NONBLOCK) failed: errno=%d", errno);
            close(fd);
            continue;
        }
        struct timeval snd = {.tv_sec = (time_t)(t->cfg.send_timeout_ms / 1000),
                              .tv_usec = (suseconds_t)(t->cfg.send_timeout_ms % 1000) * 1000};
        if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &snd, sizeof(snd)) != 0) CFT_LOGW("SO_SNDTIMEO not supported");
        /* TLS records rarely end on a segment boundary: with Nagle the tail of each record waits for the
         * peer's (delayed) ACK, which caps throughput at a few records per RTT. We batch writes ourselves. */
        int one = 1;
        if (setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one)) != 0) CFT_LOGW("TCP_NODELAY not supported");
#ifdef SO_NOSIGPIPE
        if (setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one)) != 0) CFT_LOGW("SO_NOSIGPIPE not supported");
#endif
        t->net.fd = fd;
        result = 0;
    }
    freeaddrinfo(res);
    if (result == CFT_ERR_CONNECT) CFT_LOGE("cannot connect to %s:%s", edge_host_now(t), port);
    else if (result == CFT_ERR_TIMEOUT) CFT_LOGE("connect to %s:%s timed out", edge_host_now(t), port);
    return result;
}

static int connect_tls(cft_tunnel_t *t) {
    CFT_LOGI("connecting to %s:%u", edge_host_now(t), (unsigned)t->cfg.edge_port);
    uint32_t deadline = 0;
    int rc = tcp_connect(t, &deadline);
    if (rc != 0) return rc;
    local_ip(t);

    if ((rc = mbedtls_ssl_config_defaults(&t->conf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                          MBEDTLS_SSL_PRESET_DEFAULT)) != 0) {
        log_mbedtls("ssl config", rc);
        return CFT_ERR_TLS;
    }
#ifdef MBEDTLS_SSL_PROTO_TLS1_3
    mbedtls_ssl_conf_min_tls_version(&t->conf, MBEDTLS_SSL_VERSION_TLS1_3);
#endif
    mbedtls_ssl_conf_authmode(&t->conf, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&t->conf, &t->ca, NULL);
#if MBEDTLS_VERSION_MAJOR < 4
    mbedtls_ssl_conf_rng(&t->conf, mbedtls_ctr_drbg_random, &t->drbg);
#endif
    mbedtls_ssl_conf_read_timeout(&t->conf, READ_TIMEOUT_MS);
    if ((rc = mbedtls_ssl_setup(&t->ssl, &t->conf)) != 0 || (rc = mbedtls_ssl_set_hostname(&t->ssl, EDGE_SNI)) != 0) {
        log_mbedtls("ssl setup", rc);
        return CFT_ERR_TLS;
    }
    mbedtls_ssl_set_bio(&t->ssl, t, bio_send, NULL, bio_recv_timeout);

    while ((rc = mbedtls_ssl_handshake(&t->ssl)) != 0) {
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE || rc == MBEDTLS_ERR_SSL_TIMEOUT) {
            if (atomic_load_explicit(&t->stop_requested, memory_order_acquire)) return RC_STOPPED;
            if (past(deadline)) {
                CFT_LOGE("tls handshake timed out after %u ms", (unsigned)t->cfg.handshake_timeout_ms);
                return CFT_ERR_TIMEOUT;
            }
            continue;
        }
        log_mbedtls("tls handshake", rc);
        uint32_t flags = mbedtls_ssl_get_verify_result(&t->ssl);
        if (flags) {
            char vrfy[256];
            mbedtls_x509_crt_verify_info(vrfy, sizeof(vrfy), "  ", flags);
            CFT_LOGE("certificate verification:\n%s", vrfy);
        }
        return CFT_ERR_TLS;
    }
    CFT_LOGD("tls up: %s %s", mbedtls_ssl_get_version(&t->ssl), mbedtls_ssl_get_ciphersuite(&t->ssl));
    return 0;
}

static int setup_h2(cft_tunnel_t *t) {
    nghttp2_session_callbacks *cb;
    if (nghttp2_session_callbacks_new(&cb) != 0) return CFT_ERR_NOMEM;
    nghttp2_session_callbacks_set_send_callback2(cb, send_cb);
    nghttp2_session_callbacks_set_on_begin_headers_callback(cb, on_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(cb, on_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, on_frame_recv);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, on_data_chunk);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb, on_stream_close);
    int rc = nghttp2_session_server_new(&t->h2, cb, t);
    nghttp2_session_callbacks_del(cb);
    if (rc != 0) return CFT_ERR_NOMEM;

    uint32_t max_concurrent = (t->cfg.max_streams < UINT32_MAX) ? (t->cfg.max_streams + 1) : UINT32_MAX;
    nghttp2_settings_entry settings[] = {
        {NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, max_concurrent /* + control stream */},
        {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE, 16 * 1024},
    };
    nghttp2_submit_settings(t->h2, NGHTTP2_FLAG_NONE, settings, 2);
    return 0;
}

static void begin_stop(cft_tunnel_t *t) {
    t->stopping = true;
    t->stop_deadline = cft_now_ms() + UNREGISTER_GRACE_MS;
    if (t->rpc == RPC_REGISTERED && t->ctrl_stream > 0) {
        uint8_t buf[256];
        CFT_LOGI("stopping: unregistering connection");
        rpc_send(t, buf, cft_rpc_unregister(buf, sizeof(buf), Q_UNREGISTER, t->import_id));
        t->rpc = RPC_UNREGISTER_SENT;
    } else {
        t->rpc = RPC_DONE;
    }
}

static void close_graceful(cft_tunnel_t *t) {
    nghttp2_session_terminate_session(t->h2, NGHTTP2_NO_ERROR);
    t->sent_iter = 0;
    nghttp2_session_send(t->h2);
    mbedtls_ssl_close_notify(&t->ssl);
}

static size_t inflight(const cft_tunnel_t *t) {
    size_t n = 0;
    for (const stream_t *s = t->streams; s; s = s->next)
        if (s->type == ST_HTTP || s->type == ST_CONFIG || s->type == ST_WEBSOCKET) n++;
    return n;
}

/* How a lost connection ends: a close that follows an accepted GOAWAY is part of the drain. */
static int closed_rc(const cft_tunnel_t *t) {
    return t->draining && !t->stopping ? CFT_DRAINED : CFT_ERR_CLOSED;
}

/* Registration deadline: CFT_ERR_TIMEOUT if the edge has not completed registerConnection in time, else 0. */
static int register_check(const cft_tunnel_t *t, uint32_t reg_deadline) {
    if (t->rpc < RPC_REGISTERED && !t->stopping && past(reg_deadline)) return CFT_ERR_TIMEOUT;
    return 0;
}

/* Is there something to read right now (already decrypted, buffered, or on the socket)? Never blocks. */
static bool readable_now(cft_tunnel_t *t) {
    if (mbedtls_ssl_get_bytes_avail(&t->ssl) > 0 || mbedtls_ssl_check_pending(&t->ssl)) return true;
    /* select() directly: IDF's mbedTLS port does not ship mbedtls_net_poll(). fd < FD_SETSIZE was checked at connect. */
    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(t->net.fd, &rfds);
    struct timeval tv = {0, 0};
    int pr = select(t->net.fd + 1, &rfds, NULL, NULL, &tv);
    return pr != 0; /* an error (e.g. EINTR) also goes to the real read, which reports it */
}

static int serve(cft_tunnel_t *t) {
    uint32_t last_tick = t->last_rx_ms = cft_now_ms();
    uint32_t reg_deadline = last_tick + t->cfg.register_timeout_ms;
    for (;;) {
        uint32_t now = cft_now_ms();
        if (atomic_load_explicit(&t->stop_requested, memory_order_acquire) && !t->stopping) begin_stop(t);
        if (t->stopping && (t->rpc == RPC_DONE || past(t->stop_deadline))) {
            close_graceful(t);
            return RC_STOPPED;
        }
        if (register_check(t, reg_deadline)) {
            CFT_LOGE("registration not completed within %u ms", (unsigned)t->cfg.register_timeout_ms);
            return CFT_ERR_TIMEOUT;
        }
        if (t->draining && !t->stopping) {
            size_t n = inflight(t);
            if (n == 0 || past(t->drain_deadline)) {
                if (n) CFT_LOGW("drain timeout, abandoning %zu requests", n);
                CFT_LOGI("drained after GOAWAY, reconnecting");
                close_graceful(t);
                return CFT_DRAINED;
            }
        }
        bool tick = (uint32_t)(now - last_tick) >= READ_TIMEOUT_MS;
        if (tick) last_tick = now;
        poll_streams(t, tick);
        t->sent_iter = 0;
        t->budget_hit = false;
        if (nghttp2_session_send(t->h2) != 0) return t->fatal ? t->fatal : closed_rc(t);
        if (t->fatal) return t->fatal;
        if (!nghttp2_session_want_read(t->h2) && !nghttp2_session_want_write(t->h2)) {
            CFT_LOGW("edge ended the http/2 session");
            return closed_rc(t);
        }
        /* The send stopped at its budget: serve incoming frames (PING acks) before sending more, but do not wait for them. */
        if (t->budget_hit && !readable_now(t)) continue;

        /* Drain all currently buffered/available TLS records so a small TCP receive window (lwIP's 5760 B)
         * cannot fill up with WINDOW_UPDATEs and incoming requests while we are busy sending. */
        for (int reads = 0; reads < 32; reads++) {
            int n = mbedtls_ssl_read(&t->ssl, t->rbuf, sizeof(t->rbuf));
            if (n == MBEDTLS_ERR_SSL_TIMEOUT || n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
                /* Only a read that timed out proves silence (a slow handler must not look like a dead peer). */
                if (!t->stopping && (uint32_t)(cft_now_ms() - t->last_rx_ms) > t->cfg.idle_timeout_ms) {
                    CFT_LOGE("nothing received from the edge for %u ms, reconnecting", (unsigned)t->cfg.idle_timeout_ms);
                    return CFT_ERR_TIMEOUT;
                }
                break;
            }
#ifdef MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET
            if (n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
                t->last_rx_ms = cft_now_ms();
                if (!readable_now(t)) break;
                continue;
            }
#endif
            if (n == 0 || n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
                CFT_LOGW("edge closed the connection");
                return closed_rc(t);
            }
            if (n < 0) {
                log_mbedtls("tls read", n);
                return closed_rc(t);
            }
            t->last_rx_ms = cft_now_ms();
            nghttp2_ssize rv = nghttp2_session_mem_recv2(t->h2, t->rbuf, (size_t)n);
            if (rv < 0) {
                CFT_LOGE("http/2 error: %s", nghttp2_strerror((int)rv));
                return CFT_ERR_PROTOCOL;
            }
            if (t->fatal) {
                t->sent_iter = 0;
                nghttp2_session_send(t->h2); /* flush anything queued, e.g. Finish */
                return t->fatal;
            }
            if (atomic_load_explicit(&t->stop_requested, memory_order_acquire) || !nghttp2_session_want_read(t->h2) ||
                !readable_now(t))
                break;
        }
    }
}

int cft_tunnel_run(cft_tunnel_t *t) {
    if (!t) return CFT_ERR_ARG;
    t->should_retry = true;
    t->retry_after_ms = 0;
    if (atomic_exchange_explicit(&t->stop_requested, 0, memory_order_acq_rel)) { /* stop latched between runs: consume it */
        return 0;
    }
    t->stopping = false;
    t->draining = false;
    t->fatal = 0;
    t->cwin_logged = false;
    t->cwin_max = 0;
    t->sent_iter = 0;
    t->budget_hit = false;
    t->rpc = RPC_IDLE;
    t->ctrl_stream = -1;
    t->import_id = 0;
    mbedtls_net_init(&t->net);
    mbedtls_ssl_init(&t->ssl);
    mbedtls_ssl_config_init(&t->conf);

    int rc = connect_tls(t);
    if (rc == 0) rc = setup_h2(t);
    if (rc == 0) rc = serve(t);
    if (rc < 0 && t->rpc != RPC_REGISTERED && t->attempts < 255) t->attempts++; /* attempts is reset by a successful registration */
    if (t->cwin_max) CFT_LOGD("edge connection window peaked at %d bytes", (int)t->cwin_max);

    if (t->h2) nghttp2_session_del(t->h2);
    t->h2 = NULL;
    while (t->streams) stream_free(t, t->streams);
    buf_free(&t->ctrl_in);
    buf_free_zeroize(&t->ctrl_out);
    t->ctrl_out_sent = 0;
    drain_gone(t);
    mbedtls_ssl_free(&t->ssl);
    mbedtls_ssl_config_free(&t->conf);
    mbedtls_net_free(&t->net);
    region_after_run(t, rc);
    if (rc == RC_STOPPED) {
        atomic_store_explicit(&t->stop_requested, 0, memory_order_release); /* consumed by this run */
        rc = 0;
    }
    return rc;
}

/* --------------------------------------------------------- request/response */

const char *cft_req_method(const cft_request_t *r) { return (r && r->method) ? r->method : ""; }
const char *cft_req_path(const cft_request_t *r) { return (r && r->path) ? r->path : "/"; }
const char *cft_req_host(const cft_request_t *r) { return (r && r->authority) ? r->authority : ""; }

const char *cft_req_header(const cft_request_t *r, const char *name) {
    if (!r || !name) return NULL;
    for (size_t i = 0; i < r->nhdrs; i++)
        if (strcasecmp(r->hdrs[i].name, name) == 0) return r->hdrs[i].value;
    return NULL;
}

size_t cft_req_header_count(const cft_request_t *r) { return r ? r->nhdrs : 0; }

bool cft_req_header_at(const cft_request_t *r, size_t idx, const char **name, const char **value) {
    if (!r || idx >= r->nhdrs) return false;
    if (name) *name = r->hdrs[idx].name;
    if (value) *value = r->hdrs[idx].value;
    return true;
}

const uint8_t *cft_req_body(const cft_request_t *r, size_t *len) {
    if (!r) {
        if (len) *len = 0;
        return NULL;
    }
    if (len) *len = r->body.len;
    return r->body.p;
}

void *cft_req_body_ctx(const cft_request_t *r) { return r ? r->body_ctx : NULL; }

void cft_res_status(cft_response_t *res, int status) {
    if (!res) return;
    res->status = status;
}

static bool has_prefix_ci(const char *s, const char *prefix) { return strncasecmp(s, prefix, strlen(prefix)) == 0; }

static bool is_tchar(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c != 0 && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

int cft_res_header(cft_response_t *res, const char *name, const char *value) {
    if (!res || !name || !value || !*name) return CFT_ERR_ARG;
    for (const char *c = name; *c; c++)
        if (!is_tchar(*c)) return CFT_ERR_ARG; /* RFC 9110 token; also covers ':' and CTLs */
    for (const unsigned char *c = (const unsigned char *)value; *c; c++) {
        if ((*c < 0x20 && *c != '\t') || *c == 0x7f) return CFT_ERR_ARG; /* RFC 9110 field-value: no CTLs except HTAB */
    }
    if (name[0] == ':' || has_prefix_ci(name, "cf-int-") || has_prefix_ci(name, "cf-cloudflared-") ||
        has_prefix_ci(name, "cf-proxy-"))
        return CFT_ERR_ARG; /* control headers: cloudflared drops them too */
    if (strcasecmp(name, "content-length") == 0) {
        size_t n = strlen(value);
        if (n == 0 || n > 15) return CFT_ERR_ARG;
        for (size_t i = 0; i < n; i++)
            if (value[i] < '0' || value[i] > '9') return CFT_ERR_ARG;
        res->clen = strtoll(value, NULL, 10);
        return 0;
    }
    hdr_t *h = realloc(res->hdrs, (res->nhdrs + 1) * sizeof(*h));
    if (!h) return CFT_ERR_NOMEM;
    res->hdrs = h;
    h[res->nhdrs].name = strdup(name);
    h[res->nhdrs].value = strdup(value);
    if (!h[res->nhdrs].name || !h[res->nhdrs].value) {
        free(h[res->nhdrs].name);
        free(h[res->nhdrs].value);
        return CFT_ERR_NOMEM;
    }
    res->nhdrs++;
    return 0;
}

void cft_res_reset_headers(cft_response_t *res) {
    if (!res) return;
    for (size_t i = 0; i < res->nhdrs; i++) {
        free(res->hdrs[i].name);
        free(res->hdrs[i].value);
    }
    free(res->hdrs);
    res->hdrs = NULL;
    res->nhdrs = 0;
    res->clen = -1;
}

int cft_res_write(cft_response_t *res, const void *data, size_t len) {
    if (!res || (!data && len > 0) || res->read_fn) return CFT_ERR_ARG;
    return buf_append(&res->body, data, len) ? 0 : CFT_ERR_NOMEM;
}

int cft_res_print(cft_response_t *res, const char *str) {
    if (!res || !str) return CFT_ERR_ARG;
    return cft_res_write(res, str, strlen(str));
}

int cft_res_stream(cft_response_t *res, cft_stream_read_fn read_fn, void *ctx) {
    if (!res || !read_fn || res->body.len || res->read_fn) return CFT_ERR_ARG;
    res->read_fn = read_fn;
    res->ctx = ctx;
    return 0;
}

void cft_res_stream_cleanup(cft_response_t *res, cft_stream_cleanup_fn cleanup) {
    if (!res) return;
    res->cleanup = cleanup;
}

cft_deferred_t *cft_res_defer(cft_response_t *res) {
    if (!res || !res->deferrable || !res->tun || res->defer) return NULL; /* handler response only, once */
    cft_deferred_t *d = calloc(1, sizeof(*d));
    if (!d) return NULL;
    d->refs = 2; /* stream + completer */
    d->tun = res->tun;
    res_init(&d->res);
    cft_lock();
    d->next = d->tun->defers;
    if (d->next) d->next->prev = d;
    d->tun->defers = d;
    cft_unlock();
    res->defer = d;
    return d;
}

cft_response_t *cft_deferred_response(cft_deferred_t *d) { return d ? &d->res : NULL; }

int cft_deferred_complete(cft_deferred_t *d) {
    if (!d) return CFT_ERR_ARG;
    bool gone, queued = false;
    cft_lock();
    gone = d->closed;
    if (gone) {
        /* The stream is gone and the completer's is the only reference left. The tunnel task releases the response
         * (and runs its stream cleanup); with no tunnel left (cft_tunnel_free) the caller has to. */
        if (d->tun) {
            defer_unlink(d);
            d->next = d->tun->gone;
            d->tun->gone = d;
            queued = true;
        }
    } else {
        d->ready = true;
        d->refs--; /* the stream still holds its reference */
    }
    cft_unlock();
    if (gone && !queued) {
        res_free(&d->res);
        free(d);
    }
    return gone ? CFT_ERR_GONE : 0;
}

static size_t ws_grow_cap(size_t cur, size_t need) {
    size_t cap = cur ? cur : 256;
    while (cap < need) cap *= 2;
    return cap > WS_OUT_MAX ? WS_OUT_MAX : cap;
}

/* Caller holds cft_lock(); appends data if it fits in ws->out.cap (compacting if needed). */
static bool ws_try_append(cft_ws_t *ws, const void *data, size_t len, size_t avail) {
    if (ws->out.len + len <= ws->out.cap) {
        memcpy(ws->out.p + ws->out.len, data, len);
        ws->out.len += len;
        ws->dirty = true;
        return true;
    }
    if (avail + len <= ws->out.cap) {
        if (avail) memmove(ws->out.p, ws->out.p + ws->out_sent, avail);
        ws->out.len = avail;
        ws->out_sent = 0;
        memcpy(ws->out.p + ws->out.len, data, len);
        ws->out.len += len;
        ws->dirty = true;
        return true;
    }
    return false;
}

int cft_ws_send(cft_ws_t *ws, const void *data, size_t len) {
    if (!ws || (!data && len > 0)) return CFT_ERR_ARG;
    for (;;) {
        cft_lock();
        if (ws->closed || ws->eof) {
            cft_unlock();
            return CFT_ERR_GONE;
        }
        if (len == 0) {
            cft_unlock();
            return 0;
        }
        size_t avail = ws->out.len - ws->out_sent;
        if (len > WS_OUT_MAX || avail > WS_OUT_MAX - len) {
            cft_unlock();
            return CFT_ERR_NOMEM;
        }
        if (ws_try_append(ws, data, len, avail)) {
            cft_unlock();
            return 0;
        }
        size_t cap = ws_grow_cap(ws->out.cap, avail + len);
        cft_unlock();

        uint8_t *nb = malloc(cap);
        if (!nb) return CFT_ERR_NOMEM;

        cft_lock();
        if (ws->closed || ws->eof) {
            cft_unlock();
            free(nb);
            return CFT_ERR_GONE;
        }
        avail = ws->out.len - ws->out_sent;
        if (avail > WS_OUT_MAX - len) {
            cft_unlock();
            free(nb);
            return CFT_ERR_NOMEM;
        }
        if (ws_try_append(ws, data, len, avail)) {
            cft_unlock();
            free(nb);
            return 0;
        }
        if (avail + len <= cap) {
            if (avail) memcpy(nb, ws->out.p + ws->out_sent, avail);
            memcpy(nb + avail, data, len);
            uint8_t *old = ws->out.p;
            ws->out.p = nb;
            ws->out.cap = cap;
            ws->out.len = avail + len;
            ws->out_sent = 0;
            ws->dirty = true;
            cft_unlock();
            free(old);
            return 0;
        }
        cft_unlock();
        free(nb);
    }
}

void cft_ws_close(cft_ws_t *ws) {
    if (!ws) return;
    cft_lock();
    if (!ws->closed && !ws->eof) {
        ws->eof = true;
        ws->dirty = true;
    }
    cft_unlock();
}

void cft_ws_ref(cft_ws_t *ws) {
    if (!ws) return;
    cft_lock();
    ws->refs++;
    cft_unlock();
}

void cft_ws_unref(cft_ws_t *ws) {
    if (!ws) return;
    ws_unref(ws);
}
