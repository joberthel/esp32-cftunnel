/*
 * Harness: drives the real cftunnel.c nghttp2 callbacks against an in-memory nghttp2 client (no sockets, no TLS).
 * It #includes the implementation to reach the static callbacks. Covers deferred/streaming responses, GOAWAY
 * classification, the registration deadline predicate, body OOM handling, header rules and cleanup threading.
 * Exit code 0 only if every CHECK passed.
 */
#include <stdlib.h>
/* Fault injection for buf_append(): make the n-th realloc from now fail. */
static int g_fail_realloc_in = -1;
static void *test_realloc(void *p, size_t n) {
    if (g_fail_realloc_in >= 0 && g_fail_realloc_in-- == 0) return NULL;
    return realloc(p, n);
}
#define realloc test_realloc

#include "../src/cftunnel.c"
#include <pthread.h>

#include "check.h"

static buf_t wire_s2c; /* server -> client bytes */
static nghttp2_session *cli;
static int cleanups, reads, handler_calls;
static pthread_t cleanup_thread;
static int got_status[64];
static size_t got_body[64];
static int got_empty_data[64];
static bool got_clen_hdr[64];
static bool got_end_stream[64];
static char got_meta[64][64];
static char got_resp_hdrs[64][256];
static uint8_t cli_rx[1024];
static size_t cli_rx_len;
static bool closed_cli[64];
static uint32_t closed_err[64];

static nghttp2_ssize srv_send(nghttp2_session *h, const uint8_t *d, size_t l, int f, void *u) {
    (void)h; (void)f; (void)u;
    /* (realloc)(...) bypasses the fault-injecting macro: only the library's own allocations may fail */
    uint8_t *p = (realloc)(wire_s2c.p, wire_s2c.len + l);
    CHECK(p);
    wire_s2c.p = p;
    memcpy(p + wire_s2c.len, d, l);
    wire_s2c.len += l;
    return (nghttp2_ssize)l;
}
static nghttp2_ssize cli_send(nghttp2_session *h, const uint8_t *d, size_t l, int f, void *u) {
    (void)h; (void)f;
    cft_tunnel_t *t = u;
    nghttp2_ssize rv = nghttp2_session_mem_recv2(t->h2, d, l);
    CHECK(rv == (nghttp2_ssize)l);
    return (nghttp2_ssize)l;
}
static int cli_hdr(nghttp2_session *h, const nghttp2_frame *fr, const uint8_t *n, size_t nl, const uint8_t *v, size_t vl,
                   uint8_t fl, void *u) {
    (void)h; (void)fl; (void)u;
    int32_t id = fr->hd.stream_id;
    if (id < 0 || id >= 64) return 0;
    if (nl == 7 && !memcmp(n, ":status", 7)) got_status[id] = atoi((const char *)v);
    else if (nl == 14 && !memcmp(n, "content-length", 14)) got_clen_hdr[id] = true;
    else if (nl == 28 && !memcmp(n, "cf-cloudflared-response-meta", 28) && vl < sizeof(got_meta[id])) {
        memcpy(got_meta[id], v, vl);
        got_meta[id][vl] = 0;
    } else if (nl == 31 && !memcmp(n, "cf-cloudflared-response-headers", 31) && vl < sizeof(got_resp_hdrs[id])) {
        memcpy(got_resp_hdrs[id], v, vl);
        got_resp_hdrs[id][vl] = 0;
    }
    return 0;
}
static int cli_data(nghttp2_session *h, uint8_t f, int32_t id, const uint8_t *d, size_t l, void *u) {
    (void)h; (void)f; (void)u;
    if (id >= 0 && id < 64) got_body[id] += l;
    if (cli_rx_len + l <= sizeof(cli_rx)) {
        memcpy(cli_rx + cli_rx_len, d, l);
        cli_rx_len += l;
    }
    return 0;
}
static int cli_frame(nghttp2_session *h, const nghttp2_frame *fr, void *u) {
    (void)h; (void)u;
    if (fr->hd.stream_id >= 0 && fr->hd.stream_id < 64) {
        if (fr->hd.type == NGHTTP2_DATA && fr->hd.length == 0) got_empty_data[fr->hd.stream_id]++;
        if ((fr->hd.type == NGHTTP2_DATA || fr->hd.type == NGHTTP2_HEADERS) && (fr->hd.flags & NGHTTP2_FLAG_END_STREAM))
            got_end_stream[fr->hd.stream_id] = true;
    }
    return 0;
}
static int cli_close(nghttp2_session *h, int32_t id, uint32_t e, void *u) {
    (void)h; (void)u;
    if (id >= 0 && id < 64) {
        closed_cli[id] = true;
        closed_err[id] = e;
    }
    return 0;
}

static void pump(cft_tunnel_t *t) {
    for (int i = 0; i < 50; i++) {
        nghttp2_session_send(cli);
        nghttp2_session_send(t->h2);
        if (wire_s2c.len) {
            nghttp2_session_mem_recv2(cli, wire_s2c.p, wire_s2c.len);
            wire_s2c.len = 0;
        }
    }
}

static cft_tunnel_t *mk(cft_handler_fn h) {
    cft_tunnel_t *t = calloc(1, sizeof(*t));
    CHECK(t);
    atomic_init(&t->stop_requested, 0);
    t->cfg.handler = h;
    t->cfg.max_request_body = 16384;
    t->cfg.max_streams = 8;
    t->cfg.drain_timeout_ms = 30000;
    t->cfg.send_budget_bytes = DEFAULT_SEND_BUDGET;
    t->ctrl_stream = -1;
    nghttp2_session_callbacks *cb;
    nghttp2_session_callbacks_new(&cb);
    nghttp2_session_callbacks_set_send_callback2(cb, srv_send);
    nghttp2_session_callbacks_set_on_begin_headers_callback(cb, on_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(cb, on_header);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, on_frame_recv);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, on_data_chunk);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb, on_stream_close);
    nghttp2_session_server_new(&t->h2, cb, t);
    nghttp2_session_callbacks_del(cb);
    nghttp2_submit_settings(t->h2, 0, NULL, 0);

    nghttp2_session_callbacks_new(&cb);
    nghttp2_session_callbacks_set_send_callback2(cb, cli_send);
    nghttp2_session_callbacks_set_on_header_callback(cb, cli_hdr);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, cli_frame);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, cli_data);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb, cli_close);
    nghttp2_session_client_new(&cli, cb, t);
    nghttp2_session_callbacks_del(cb);
    nghttp2_submit_settings(cli, 0, NULL, 0);
    memset(got_status, 0, sizeof got_status);
    memset(got_empty_data, 0, sizeof got_empty_data);
    memset(got_clen_hdr, 0, sizeof got_clen_hdr);
    memset(got_end_stream, 0, sizeof got_end_stream);
    memset(got_meta, 0, sizeof got_meta);
    memset(got_resp_hdrs, 0, sizeof got_resp_hdrs);
    cli_rx_len = 0;
    memset(got_body, 0, sizeof got_body);
    memset(closed_cli, 0, sizeof closed_cli);
    memset(closed_err, 0, sizeof closed_err);
    cleanups = reads = handler_calls = 0;
    g_fail_realloc_in = -1;
    return t;
}

/* What cft_tunnel_run() does at the end of a run. */
static void end_run(cft_tunnel_t *t) {
    nghttp2_session_del(t->h2);
    t->h2 = NULL;
    while (t->streams) stream_free(t, t->streams);
    buf_free(&t->ctrl_in);
    buf_free(&t->ctrl_out);
    t->ctrl_out_sent = 0;
    drain_gone(t);
    nghttp2_session_del(cli);
    cli = NULL;
}
static void teardown(cft_tunnel_t *t) {
    end_run(t);
    cft_tunnel_free(t); /* t was calloc'ed, never initialised for TLS: every free is a no-op on zeroes */
}
static int32_t req(const char *method, const char *path) {
    nghttp2_nv nv[] = {NV(":method", method), NV(":path", path), NV(":scheme", "https"), NV(":authority", "x")};
    return nghttp2_submit_request2(cli, NULL, nv, 4, NULL, NULL);
}

/* ---- handlers ---- */
static cft_deferred_t *g_d, *g_d_second;
static cft_response_t *g_res;
static void h_defer(const cft_request_t *rq, cft_response_t *rs, void *u) {
    (void)rq; (void)u;
    handler_calls++;
    g_res = rs;
    g_d = cft_res_defer(rs);
    g_d_second = cft_res_defer(rs); /* once per request */
}
static void h_count(const cft_request_t *rq, cft_response_t *rs, void *u) {
    (void)u;
    size_t n;
    cft_req_body(rq, &n);
    handler_calls++;
    got_body[0] = n;
    cft_res_print(rs, "ok");
}
static void h_trailer(const cft_request_t *rq, cft_response_t *rs, void *u) {
    (void)u;
    handler_calls++;
    CHECK(cft_req_header_count(rq) == 1);
    CHECK(cft_req_header(rq, "x-init") && strcmp(cft_req_header(rq, "x-init"), "1") == 0);
    CHECK(cft_req_header(rq, "x-trailer") == NULL);
    cft_res_print(rs, "ok");
}

static int again_left;
static int rd(void *ctx, uint8_t *b, size_t l) {
    (void)ctx; reads++;
    if (again_left > 0) { again_left--; return CFT_AGAIN; }
    if (again_left == 0) { again_left = -1; memset(b, 'x', l < 100 ? l : 100); return 100; }
    return 0;
}
static void cl(void *ctx) { (void)ctx; cleanups++; cleanup_thread = pthread_self(); }
static void h_stream(const cft_request_t *rq, cft_response_t *rs, void *u) {
    (void)rq; (void)u;
    cft_res_stream(rs, rd, NULL);
    cft_res_stream_cleanup(rs, cl);
}
static void h_stream_clen(const cft_request_t *rq, cft_response_t *rs, void *u) {
    (void)rq; (void)u;
    cft_res_header(rs, "Content-Length", "100");
    cft_res_stream(rs, rd, NULL);
    cft_res_stream_cleanup(rs, cl);
}
static int short_rd_done;
static int rd_short(void *ctx, uint8_t *b, size_t l) {
    (void)ctx; reads++;
    if (!short_rd_done) {
        short_rd_done = 1;
        size_t n = l < 10 ? l : 10;
        memset(b, 'x', n);
        return (int)n;
    }
    return 0;
}
static void h_stream_clen_short(const cft_request_t *rq, cft_response_t *rs, void *u) {
    (void)rq; (void)u;
    short_rd_done = 0;
    cft_res_header(rs, "Content-Length", "100");
    cft_res_stream(rs, rd_short, NULL);
    cft_res_stream_cleanup(rs, cl);
}

static void h_status_edge(const cft_request_t *rq, cft_response_t *rs, void *u) {
    (void)u;
    const char *p = cft_req_path(rq);
    if (strcmp(p, "/s99") == 0) {
        cft_res_status(rs, 99);
        cft_res_print(rs, "clamped");
    } else if (strcmp(p, "/s199") == 0) {
        cft_res_status(rs, 199);
        cft_res_print(rs, "clamped");
    } else if (strcmp(p, "/s600") == 0) {
        cft_res_status(rs, 600);
        cft_res_print(rs, "clamped");
    } else if (strcmp(p, "/s204") == 0) {
        cft_res_status(rs, 204);
        cft_res_print(rs, "ignored");
    } else if (strcmp(p, "/s304") == 0) {
        cft_res_status(rs, 304);
        cft_res_print(rs, "ignored");
    }
}

static int rd_err(void *ctx, uint8_t *b, size_t l) {
    (void)ctx; (void)b; (void)l;
    reads++;
    return -1; /* != CFT_AGAIN */
}

static void h_stream_err(const cft_request_t *rq, cft_response_t *rs, void *u) {
    (void)rq; (void)u;
    cft_res_stream(rs, rd_err, NULL);
    cft_res_stream_cleanup(rs, cl);
}

static void *complete_thread(void *a) { return (void *)(intptr_t)cft_deferred_complete(a); }
static void *stop_thread(void *a) {
    cft_tunnel_stop(a);
    return NULL;
}
static int complete_in_thread(cft_deferred_t *d) {
    pthread_t th;
    void *rv;
    CHECK(pthread_create(&th, NULL, complete_thread, d) == 0);
    pthread_join(th, &rv);
    return (int)(intptr_t)rv;
}

static void fill_stream_cleanup(cft_deferred_t *d) {
    cft_res_print(cft_deferred_response(d), "late"); /* buffered body ... */
    cft_response_t *r = cft_deferred_response(d);
    free(r->body.p); /* ... replaced by a stream: cft_res_stream refuses a response with a buffered body */
    memset(&r->body, 0, sizeof(r->body));
    CHECK(cft_res_stream(r, rd, NULL) == 0);
    cft_res_stream_cleanup(r, cl);
}

/* POST of three 1000-byte DATA frames; fail_realloc_in >= 0 arms the allocation fault injector for the body buffer. */
static size_t post_sent;
static nghttp2_ssize post_prov(nghttp2_session *s, int32_t sid, uint8_t *buf, size_t len, uint32_t *flags,
                               nghttp2_data_source *src, void *ud) {
    (void)s; (void)sid; (void)src; (void)ud;
    size_t n = len < 1000 ? len : 1000;
    memset(buf, 'p', n);
    post_sent += n;
    if (post_sent >= 3000) *flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)n;
}
static int32_t post_3000(cft_tunnel_t *t, int fail_realloc_in) {
    nghttp2_nv nv[] = {NV(":method", "POST"), NV(":path", "/post"), NV(":scheme", "https"), NV(":authority", "x")};
    nghttp2_data_provider2 dp = {.read_callback = post_prov};
    post_sent = 0;
    g_fail_realloc_in = fail_realloc_in;
    int32_t id = nghttp2_submit_request2(cli, NULL, nv, 4, &dp, NULL);
    pump(t);
    g_fail_realloc_in = -1;
    return id;
}

/* ---- request-header-iterator & streaming-request-body test helpers ---- */
static void h_hdr_iter(const cft_request_t *rq, cft_response_t *rs, void *u) {
    (void)u;
    handler_calls++;
    CHECK(cft_req_header_count(NULL) == 0);
    CHECK(!cft_req_header_at(NULL, 0, NULL, NULL));
    CHECK(cft_req_header_count(rq) == 3);
    const char *n = NULL, *v = NULL;
    CHECK(cft_req_header_at(rq, 0, &n, &v) && strcmp(n, "x-one") == 0 && strcmp(v, "1") == 0);
    CHECK(cft_req_header_at(rq, 1, &n, &v) && strcmp(n, "x-two") == 0 && strcmp(v, "two") == 0);
    CHECK(cft_req_header_at(rq, 2, &n, NULL) && strcmp(n, "x-empty") == 0);
    CHECK(cft_req_header_at(rq, 2, NULL, &v) && strcmp(v, "") == 0);
    CHECK(!cft_req_header_at(rq, 3, &n, &v));
    cft_res_print(rs, "ok");
}

typedef struct {
    size_t bytes;
    uint8_t expect;
    bool mismatch;
    int abort_after;
    int cleanups;
} rb_stream_ctx_t;

static rb_stream_ctx_t g_rb_ctx;
static int g_rb_begin_calls;
static bool g_rb_return_null;
static int g_rb_cleanups;

static void *rb_begin(const cft_request_t *rq, void *user) {
    (void)user;
    g_rb_begin_calls++;
    if (g_rb_return_null) return NULL;
    CHECK(strcmp(cft_req_path(rq), "/upload") == 0);
    return &g_rb_ctx;
}
static int rb_chunk(void *body_ctx, const uint8_t *data, size_t len) {
    rb_stream_ctx_t *c = body_ctx;
    for (size_t i = 0; i < len; i++) {
        if (data[i] != (uint8_t)((c->bytes + i) & 0xff)) c->mismatch = true;
    }
    c->bytes += len;
    if (c->abort_after > 0 && c->bytes >= (size_t)c->abort_after) return -1;
    return 0;
}
static void rb_cleanup(void *body_ctx) {
    rb_stream_ctx_t *c = body_ctx;
    c->cleanups++;
    g_rb_cleanups++;
}
static void h_rb_stream(const cft_request_t *rq, cft_response_t *rs, void *u) {
    (void)u;
    handler_calls++;
    void *ctx = cft_req_body_ctx(rq);
    size_t blen = 999;
    const uint8_t *bp = cft_req_body(rq, &blen);
    if (ctx) {
        CHECK(ctx == &g_rb_ctx);
        CHECK(blen == 0 && bp == NULL);
    } else {
        got_body[0] = blen;
    }
    cft_res_print(rs, "uploaded");
}

static size_t up_target, up_sent;
static bool up_defer;
static nghttp2_ssize up_prov(nghttp2_session *s, int32_t sid, uint8_t *buf, size_t len, uint32_t *flags,
                             nghttp2_data_source *src, void *ud) {
    (void)s; (void)sid; (void)src; (void)ud;
    if (up_defer && up_sent > 0) return NGHTTP2_ERR_DEFERRED;
    size_t rem = up_target - up_sent;
    size_t n = rem < len ? rem : len;
    if (n > 4096) n = 4096;
    for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)((up_sent + i) & 0xff);
    up_sent += n;
    if (!up_defer && up_sent >= up_target) *flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)n;
}
static int32_t post_upload(cft_tunnel_t *t, size_t total, bool defer_after_first) {
    nghttp2_nv nv[] = {NV(":method", "POST"), NV(":path", "/upload"), NV(":scheme", "https"), NV(":authority", "x")};
    nghttp2_data_provider2 dp = {.read_callback = up_prov};
    up_target = total;
    up_sent = 0;
    up_defer = defer_after_first;
    int32_t id = nghttp2_submit_request2(cli, NULL, nv, 4, &dp, NULL);
    pump(t);
    return id;
}

/* ---- WebSocket test helpers ---- */
typedef struct {
    cft_ws_t *ws;
    int data_calls;
    int close_calls;
    int gone_in_close;
    size_t rx_bytes;
} ws_test_ctx_t;

static ws_test_ctx_t g_ws_ctx;
static bool g_ws_reject;
static int g_ws_reject_status;
static bool g_ws_echo;
static cft_ws_t *g_ws_handle;

static const uint8_t *g_ws_cli_tx;
static size_t g_ws_cli_tx_len, g_ws_cli_tx_sent;
static bool g_ws_cli_eof;

static nghttp2_ssize ws_cli_prov(nghttp2_session *s, int32_t sid, uint8_t *buf, size_t len, uint32_t *flags,
                                 nghttp2_data_source *src, void *ud) {
    (void)s; (void)sid; (void)src; (void)ud;
    size_t avail = g_ws_cli_tx_len - g_ws_cli_tx_sent;
    if (avail == 0) {
        if (g_ws_cli_eof) {
            *flags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        return NGHTTP2_ERR_DEFERRED;
    }
    if (len > avail) len = avail;
    memcpy(buf, g_ws_cli_tx + g_ws_cli_tx_sent, len);
    g_ws_cli_tx_sent += len;
    if (g_ws_cli_tx_sent == g_ws_cli_tx_len && g_ws_cli_eof) *flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)len;
}

static int32_t ws_open_stream(cft_tunnel_t *t, const char *path) {
    nghttp2_nv nv[] = {
        NV(":method", "GET"),
        NV(":path", path),
        NV(":scheme", "https"),
        NV(":authority", "x"),
        NV("cf-cloudflared-proxy-connection-upgrade", "websocket"),
        NV("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
    };
    nghttp2_data_provider2 dp = {.read_callback = ws_cli_prov};
    g_ws_cli_tx = NULL;
    g_ws_cli_tx_len = g_ws_cli_tx_sent = 0;
    g_ws_cli_eof = false;
    int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), &dp, NULL);
    pump(t);
    return id;
}

static void *ws_on_open(cft_ws_t *ws, const cft_request_t *rq, cft_response_t *rs, void *user) {
    (void)user;
    if (g_ws_reject) {
        if (g_ws_reject_status) cft_res_status(rs, g_ws_reject_status);
        return NULL;
    }
    const char *key = cft_req_header(rq, "sec-websocket-key");
    CHECK(key && strcmp(key, "dGhlIHNhbXBsZSBub25jZQ==") == 0);
    CHECK(cft_res_header(rs, "Sec-WebSocket-Accept", "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") == 0);
    g_ws_ctx.ws = ws;
    g_ws_handle = ws;
    return &g_ws_ctx;
}

static void ws_on_data(cft_ws_t *ws, void *ws_ctx, const uint8_t *data, size_t len) {
    ws_test_ctx_t *c = ws_ctx;
    CHECK(c == &g_ws_ctx && ws == c->ws);
    c->data_calls++;
    c->rx_bytes += len;
    if (g_ws_echo) CHECK(cft_ws_send(ws, data, len) == 0);
}

static void ws_on_close(cft_ws_t *ws, void *ws_ctx) {
    ws_test_ctx_t *c = ws_ctx;
    CHECK(c == &g_ws_ctx && ws == c->ws);
    c->close_calls++;
    c->gone_in_close = cft_ws_send(ws, "x", 1);
}

static void *ws_worker_thread(void *arg) {
    cft_ws_t *ws = arg;
    int rc = cft_ws_send(ws, "from-thread", 11);
    cft_ws_close(ws);
    return (void *)(intptr_t)rc;
}

/* ---- control-stream / RPC / config-push test helpers ---- */
static void ctrl_wr64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static const uint8_t *g_ctrl_tx;
static size_t g_ctrl_tx_len, g_ctrl_tx_sent;
static bool g_ctrl_eof;

static nghttp2_ssize ctrl_cli_prov(nghttp2_session *s, int32_t sid, uint8_t *buf, size_t len, uint32_t *flags,
                                   nghttp2_data_source *src, void *ud) {
    (void)s; (void)sid; (void)src; (void)ud;
    size_t avail = g_ctrl_tx_len - g_ctrl_tx_sent;
    if (avail == 0) {
        if (g_ctrl_eof) {
            *flags |= NGHTTP2_DATA_FLAG_EOF;
            return 0;
        }
        return NGHTTP2_ERR_DEFERRED;
    }
    if (len > avail) len = avail;
    memcpy(buf, g_ctrl_tx + g_ctrl_tx_sent, len);
    g_ctrl_tx_sent += len;
    if (g_ctrl_tx_sent == g_ctrl_tx_len && g_ctrl_eof) *flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)len;
}

static cft_tunnel_t *mk_ctrl(void) {
    cft_tunnel_t *t = mk(h_count);
    strcpy(t->tok.account_tag, "acc123");
    memcpy(t->tok.secret, "secretsecret", 12);
    t->tok.secret_len = 12;
    for (int i = 0; i < 16; i++) t->tok.tunnel_id[i] = (uint8_t)(i + 1);
    t->cfg.client_version = "2026.12.0";
    t->cfg.client_arch = "test";
    t->attempts = 3;
    t->should_retry = true;
    return t;
}

static int32_t ctrl_open_stream(cft_tunnel_t *t) {
    nghttp2_nv nv[] = {
        NV(":method", "GET"),
        NV(":path", "/"),
        NV(":scheme", "https"),
        NV(":authority", "x"),
        NV("cf-cloudflared-proxy-connection-upgrade", "control-stream"),
    };
    nghttp2_data_provider2 dp = {.read_callback = ctrl_cli_prov};
    g_ctrl_tx = NULL;
    g_ctrl_tx_len = g_ctrl_tx_sent = 0;
    g_ctrl_eof = false;
    cli_rx_len = 0;
    int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), &dp, NULL);
    pump(t);
    return id;
}

static void ctrl_send(cft_tunnel_t *t, int32_t id, const uint8_t *msg, size_t len) {
    cli_rx_len = 0;
    g_ctrl_tx = msg;
    g_ctrl_tx_len = len;
    g_ctrl_tx_sent = 0;
    g_ctrl_eof = false;
    nghttp2_session_resume_data(cli, id);
    pump(t);
}

static size_t build_bootstrap_return(uint8_t *buf, size_t cap, uint32_t export_id) {
    cft_capb_t b;
    cft_capb_init(&b, buf, cap);
    uint32_t msg = cft_capb_root(&b, 1, 1);
    cft_capb_u16(&b, msg, 0, CFT_MSG_RETURN);
    uint32_t ret = cft_capb_new_struct(&b, cft_capb_ptr(msg, 1, 0), 2, 1);
    cft_capb_u32(&b, ret, 0, Q_BOOTSTRAP);
    cft_capb_u16(&b, ret, 6, 0); /* results */
    uint32_t pl = cft_capb_new_struct(&b, cft_capb_ptr(ret, 2, 0), 0, 2);
    /* slot 0: capability pointer index 0 */
    ctrl_wr64(b.buf + 8 + (size_t)pl * 8, 3ULL | (0ULL << 32));
    /* slot 1: composite list of 1 CapDescriptor (dw=1, pc=0) */
    CHECK(!b.overflow && b.used + 2 <= b.cap);
    uint32_t tag_w = b.used;
    memset(b.buf + 8 + (size_t)tag_w * 8, 0, 16);
    b.used += 2;
    int32_t off = (int32_t)tag_w - (int32_t)(pl + 2);
    ctrl_wr64(b.buf + 8 + (size_t)(pl + 1) * 8, ((uint64_t)((uint32_t)off << 2) | 1ULL) | ((7ULL | (1ULL << 3)) << 32));
    ctrl_wr64(b.buf + 8 + (size_t)tag_w * 8, (1ULL << 2) | (1ULL << 32));
    cft_capb_u16(&b, tag_w + 1, 0, 1); /* senderHosted */
    cft_capb_u32(&b, tag_w + 1, 4, export_id);
    return cft_capb_finish(&b);
}

static size_t build_register_return_ok(uint8_t *buf, size_t cap, const uint8_t uuid[16], const char *loc, bool remote) {
    cft_capb_t b;
    cft_capb_init(&b, buf, cap);
    uint32_t msg = cft_capb_root(&b, 1, 1);
    cft_capb_u16(&b, msg, 0, CFT_MSG_RETURN);
    uint32_t ret = cft_capb_new_struct(&b, cft_capb_ptr(msg, 1, 0), 2, 1);
    cft_capb_u32(&b, ret, 0, Q_REGISTER);
    cft_capb_u16(&b, ret, 6, 0);
    uint32_t pl = cft_capb_new_struct(&b, cft_capb_ptr(ret, 2, 0), 0, 2);
    uint32_t results = cft_capb_new_struct(&b, cft_capb_ptr(pl, 0, 0), 0, 1);
    uint32_t resp = cft_capb_new_struct(&b, cft_capb_ptr(results, 0, 0), 1, 1);
    cft_capb_u16(&b, resp, 0, 1); /* connectionDetails */
    uint32_t det = cft_capb_new_struct(&b, cft_capb_ptr(resp, 1, 0), 1, 2);
    cft_capb_data(&b, cft_capb_ptr(det, 1, 0), uuid, 16);
    cft_capb_text(&b, cft_capb_ptr(det, 1, 1), loc);
    cft_capb_bit(&b, det, 0, remote);
    return cft_capb_finish(&b);
}

static size_t build_register_return_err(uint8_t *buf, size_t cap, const char *cause, int64_t retry_after_ns,
                                        bool should_retry) {
    cft_capb_t b;
    cft_capb_init(&b, buf, cap);
    uint32_t msg = cft_capb_root(&b, 1, 1);
    cft_capb_u16(&b, msg, 0, CFT_MSG_RETURN);
    uint32_t ret = cft_capb_new_struct(&b, cft_capb_ptr(msg, 1, 0), 2, 1);
    cft_capb_u32(&b, ret, 0, Q_REGISTER);
    cft_capb_u16(&b, ret, 6, 0);
    uint32_t pl = cft_capb_new_struct(&b, cft_capb_ptr(ret, 2, 0), 0, 2);
    uint32_t results = cft_capb_new_struct(&b, cft_capb_ptr(pl, 0, 0), 0, 1);
    uint32_t resp = cft_capb_new_struct(&b, cft_capb_ptr(results, 0, 0), 1, 1);
    cft_capb_u16(&b, resp, 0, 0); /* error */
    uint32_t err = cft_capb_new_struct(&b, cft_capb_ptr(resp, 1, 0), 2, 1);
    cft_capb_u64(&b, err, 0, (uint64_t)retry_after_ns);
    cft_capb_bit(&b, err, 64, should_retry);
    cft_capb_text(&b, cft_capb_ptr(err, 2, 0), cause);
    return cft_capb_finish(&b);
}

static size_t build_edge_call(uint8_t *buf, size_t cap, uint32_t qid) {
    cft_capb_t b;
    cft_capb_init(&b, buf, cap);
    uint32_t msg = cft_capb_root(&b, 1, 1);
    cft_capb_u16(&b, msg, 0, CFT_MSG_CALL);
    uint32_t call = cft_capb_new_struct(&b, cft_capb_ptr(msg, 1, 0), 1, 0);
    cft_capb_u32(&b, call, 0, qid);
    return cft_capb_finish(&b);
}

static size_t build_edge_abort(uint8_t *buf, size_t cap, const char *reason) {
    cft_capb_t b;
    cft_capb_init(&b, buf, cap);
    uint32_t msg = cft_capb_root(&b, 1, 1);
    cft_capb_u16(&b, msg, 0, CFT_MSG_ABORT);
    uint32_t ex = cft_capb_new_struct(&b, cft_capb_ptr(msg, 1, 0), 1, 1);
    cft_capb_text(&b, cft_capb_ptr(ex, 1, 0), reason);
    return cft_capb_finish(&b);
}

static size_t build_unregister_return(uint8_t *buf, size_t cap) {
    cft_capb_t b;
    cft_capb_init(&b, buf, cap);
    uint32_t msg = cft_capb_root(&b, 1, 1);
    cft_capb_u16(&b, msg, 0, CFT_MSG_RETURN);
    uint32_t ret = cft_capb_new_struct(&b, cft_capb_ptr(msg, 1, 0), 2, 1);
    cft_capb_u32(&b, ret, 0, Q_UNREGISTER);
    cft_capb_u16(&b, ret, 6, 0);
    return cft_capb_finish(&b);
}

static int32_t config_push(cft_tunnel_t *t, const char *body, size_t len) {
    nghttp2_nv nv[] = {
        NV(":method", "POST"),
        NV(":path", "/"),
        NV(":scheme", "https"),
        NV(":authority", "x"),
        NV("cf-cloudflared-proxy-connection-upgrade", "update-configuration"),
    };
    nghttp2_data_provider2 dp = {.read_callback = ctrl_cli_prov};
    g_ctrl_tx = (const uint8_t *)body;
    g_ctrl_tx_len = len;
    g_ctrl_tx_sent = 0;
    g_ctrl_eof = true;
    cli_rx_len = 0;
    int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), &dp, NULL);
    pump(t);
    return id;
}

int main(void) {
    pthread_t main_thread = pthread_self();

    /* 1. defer, visitor resets, complete from another thread -> GONE; the cleanup runs in the tunnel task */
    cft_tunnel_t *t = mk(h_defer);
    int32_t id = req("GET", "/slow");
    pump(t);
    CHECK(g_d && t->streams && t->streams->defer && t->defers == g_d);
    CHECK(g_d_second == NULL); /* second defer of the same response */
    CHECK(cft_res_defer(g_res) == NULL); /* the handler returned, the response is no longer deferrable */
    nghttp2_submit_rst_stream(cli, 0, id, NGHTTP2_CANCEL);
    pump(t);
    CHECK(!t->streams);
    fill_stream_cleanup(g_d);
    CHECK(complete_in_thread(g_d) == CFT_ERR_GONE);
    CHECK(cleanups == 0 && t->gone != NULL); /* queued, not run on the completer thread */
    poll_streams(t, false);
    CHECK(cleanups == 1 && pthread_equal(cleanup_thread, main_thread) && t->gone == NULL && t->defers == NULL);
    teardown(t);

    /* 2. complete, then poll -> response delivered */
    t = mk(h_defer);
    id = req("GET", "/slow");
    pump(t);
    cft_res_print(cft_deferred_response(g_d), "hello");
    CHECK(cft_deferred_complete(g_d) == 0);
    poll_streams(t, false);
    pump(t);
    CHECK(got_status[id] == 200 && got_body[id] == 5 && closed_cli[id]);
    CHECK(t->defers == NULL);
    teardown(t);

    /* 3. complete, then the stream closes before the poll: no leak (list empty), nothing sent */
    t = mk(h_defer);
    id = req("GET", "/slow");
    pump(t);
    CHECK(cft_deferred_complete(g_d) == 0);
    nghttp2_submit_rst_stream(cli, 0, id, NGHTTP2_CANCEL);
    pump(t);
    CHECK(!t->streams && t->defers == NULL && t->gone == NULL);
    teardown(t);

    /* 3b. tear the tunnel down with a handle outstanding, free it, then complete: GONE, released on the caller's thread */
    t = mk(h_defer);
    id = req("GET", "/slow");
    pump(t);
    cft_deferred_t *d2 = g_d;
    fill_stream_cleanup(d2);
    end_run(t); /* reconnect: the stream is gone, the handle is still in t->defers */
    CHECK(t->defers == d2);
    cft_tunnel_free(t);
    CHECK(complete_in_thread(d2) == CFT_ERR_GONE);
    CHECK(cleanups == 1 && !pthread_equal(cleanup_thread, main_thread)); /* documented exception */

    /* 3c. reconnect (end_run) with the handle outstanding, tunnel still alive: GONE is queued for the tunnel task */
    t = mk(h_defer);
    id = req("GET", "/slow");
    pump(t);
    d2 = g_d;
    fill_stream_cleanup(d2);
    end_run(t);
    CHECK(complete_in_thread(d2) == CFT_ERR_GONE);
    CHECK(cleanups == 0 && t->gone == d2);
    cft_tunnel_free(t); /* releases the queue in the calling (tunnel) thread */
    CHECK(cleanups == 1 && pthread_equal(cleanup_thread, main_thread));

    /* 4. streaming with CFT_AGAIN, resumed on ticks */
    t = mk(h_stream);
    again_left = 3;
    id = req("GET", "/s");
    pump(t);
    for (int i = 0; i < 5; i++) { poll_streams(t, true); pump(t); }
    CHECK(got_status[id] == 200 && got_body[id] == 100 && cleanups == 1 && closed_cli[id]);
    teardown(t);

    /* 4b. streaming with Content-Length: END_STREAM on the final DATA frame, no trailing 0-byte DATA frame */
    t = mk(h_stream_clen);
    again_left = 0;
    id = req("GET", "/sc");
    pump(t);
    CHECK(got_status[id] == 200 && got_body[id] == 100 && got_empty_data[id] == 0 && cleanups == 1 && closed_cli[id]);
    teardown(t);

    /* 4c. streaming with Content-Length: 100, read_fn returns 0 after 10 bytes -> RST_STREAM, no END_STREAM, cleanup once */
    t = mk(h_stream_clen_short);
    id = req("GET", "/sc-short");
    pump(t);
    CHECK(got_status[id] == 200 && got_body[id] == 10 && !got_end_stream[id] &&
          closed_cli[id] && closed_err[id] == NGHTTP2_INTERNAL_ERROR &&
          cleanups == 1 && !t->streams);
    teardown(t);

    /* 5. HEAD with a stream: no body, read_fn never called, cleanup once */
    t = mk(h_stream);
    again_left = 0;
    id = req("HEAD", "/s");
    pump(t);
    CHECK(got_status[id] == 200 && got_body[id] == 0 && reads == 0 && cleanups == 1);
    teardown(t);

    /* 6. streaming read_fn returning AGAIN, then the visitor resets */
    t = mk(h_stream);
    again_left = 1000;
    id = req("GET", "/s");
    pump(t);
    nghttp2_submit_rst_stream(cli, 0, id, NGHTTP2_CANCEL);
    pump(t);
    poll_streams(t, true);
    CHECK(cleanups == 1 && t->streams == NULL);
    teardown(t);

    /* 7. GOAWAY classification */
    t = mk(h_defer); /* NO_ERROR on a registered connection: drain, and the end of the connection is a drain too */
    t->rpc = RPC_REGISTERED;
    nghttp2_submit_goaway(cli, 0, 0, NGHTTP2_NO_ERROR, NULL, 0);
    pump(t);
    CHECK(t->draining && !t->fatal && closed_rc(t) == CFT_DRAINED);
    teardown(t);

    t = mk(h_defer); /* an error code on a registered connection: error, keeps the backoff */
    t->rpc = RPC_REGISTERED;
    nghttp2_submit_goaway(cli, 0, 0, NGHTTP2_ENHANCE_YOUR_CALM, NULL, 0);
    pump(t);
    CHECK(!t->draining && t->fatal == CFT_ERR_CLOSED && closed_rc(t) == CFT_ERR_CLOSED);
    teardown(t);

    t = mk(h_defer); /* before registration, even NO_ERROR: error */
    t->rpc = RPC_BOOTSTRAP_SENT;
    nghttp2_submit_goaway(cli, 0, 0, NGHTTP2_NO_ERROR, NULL, 0);
    pump(t);
    CHECK(!t->draining && t->fatal == CFT_ERR_CLOSED);
    teardown(t);

    t = mk(h_defer); /* while stopping (we unregistered): ignored */
    t->rpc = RPC_UNREGISTER_SENT;
    t->stopping = true;
    nghttp2_submit_goaway(cli, 0, 0, NGHTTP2_PROTOCOL_ERROR, NULL, 0);
    pump(t);
    CHECK(!t->draining && !t->fatal && closed_rc(t) == CFT_ERR_CLOSED);
    teardown(t);

    /* 7b. region failover: default host alternates after errored runs, stays after clean ones, explicit host never moves */
    {
        const char *json = "{\"a\":\"abc123\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e5f\",\"s\":\"c2VjcmV0c2VjcmV0\"}";
        char tok[256];
        cft_b64_encode_raw((const uint8_t *)json, strlen(json), tok, sizeof(tok));
        cft_config_t rc_cfg = {.token = tok, .handler = h_defer};
        cft_tunnel_t *rt = cft_tunnel_new(&rc_cfg);
        CHECK(rt);
        CHECK(strcmp(edge_host_now(rt), "region1.v2.argotunnel.com") == 0);
        region_after_run(rt, CFT_ERR_CONNECT);
        CHECK(strcmp(edge_host_now(rt), "region2.v2.argotunnel.com") == 0);
        region_after_run(rt, CFT_DRAINED); /* clean drain: stay */
        region_after_run(rt, 0);
        CHECK(strcmp(edge_host_now(rt), "region2.v2.argotunnel.com") == 0);
        region_after_run(rt, CFT_ERR_TIMEOUT);
        CHECK(strcmp(edge_host_now(rt), "region1.v2.argotunnel.com") == 0);
        cft_tunnel_free(rt);

        rc_cfg.edge_host = "127.0.0.1";
        rt = cft_tunnel_new(&rc_cfg);
        CHECK(rt);
        region_after_run(rt, CFT_ERR_CONNECT);
        CHECK(strcmp(edge_host_now(rt), "127.0.0.1") == 0);
        cft_tunnel_free(rt);

        rc_cfg.edge_host = "region1.v2.argotunnel.com"; /* explicit, even if equal to the default */
        rt = cft_tunnel_new(&rc_cfg);
        CHECK(rt);
        region_after_run(rt, CFT_ERR_CONNECT);
        CHECK(strcmp(edge_host_now(rt), "region1.v2.argotunnel.com") == 0);
        cft_tunnel_free(rt);

        /* HA conn_index = 1 with default edge_host: starts on region2, flips to region1 on error, stays on CFT_DRAINED */
        cft_config_t ha_cfg = {.token = tok, .handler = h_defer, .conn_index = 1};
        rt = cft_tunnel_new(&ha_cfg);
        CHECK(rt);
        CHECK(strcmp(edge_host_now(rt), "region2.v2.argotunnel.com") == 0);
        region_after_run(rt, CFT_DRAINED);
        CHECK(strcmp(edge_host_now(rt), "region2.v2.argotunnel.com") == 0);
        region_after_run(rt, CFT_ERR_CONNECT);
        CHECK(strcmp(edge_host_now(rt), "region1.v2.argotunnel.com") == 0);
        region_after_run(rt, CFT_DRAINED);
        CHECK(strcmp(edge_host_now(rt), "region1.v2.argotunnel.com") == 0);
        region_after_run(rt, CFT_ERR_TIMEOUT);
        CHECK(strcmp(edge_host_now(rt), "region2.v2.argotunnel.com") == 0);
        cft_tunnel_free(rt);
    }

    /* 8. deferred twice / nested: the nested handle is refused, nothing leaks */
    t = mk(h_defer);
    id = req("GET", "/n");
    pump(t);
    CHECK(g_d && !g_d_second);
    CHECK(cft_res_defer(cft_deferred_response(g_d)) == NULL);
    CHECK(cft_deferred_complete(g_d) == 0);
    poll_streams(t, false);
    pump(t);
    CHECK(got_status[id] == 200 && t->defers == NULL);
    teardown(t);

    /* 9. OOM while buffering a request body: stream reset with INTERNAL_ERROR, handler never called */
    t = mk(h_count);
    id = post_3000(t, 1); /* chunk 1 grows the buffer (ok), chunk 2 needs to grow it again (fails) */
    CHECK(handler_calls == 0 && closed_cli[id] && closed_err[id] == NGHTTP2_INTERNAL_ERROR && !t->streams);
    teardown(t);

    /* 9b. the same request without OOM reaches the handler with the full body */
    t = mk(h_count);
    id = post_3000(t, -1);
    CHECK(handler_calls == 1 && got_body[0] == 3000 && got_status[id] == 200);
    teardown(t);

    /* 10. registration deadline predicate */
    t = mk(h_defer);
    uint32_t now = cft_now_ms();
    t->rpc = RPC_REGISTER_SENT;
    CHECK(register_check(t, now - 10) == CFT_ERR_TIMEOUT);
    CHECK(register_check(t, now + 100000) == 0);
    t->rpc = RPC_IDLE;
    CHECK(register_check(t, now - 10) == CFT_ERR_TIMEOUT);
    t->rpc = RPC_REGISTERED;
    CHECK(register_check(t, now - 10) == 0);
    t->rpc = RPC_IDLE;
    t->stopping = true;
    CHECK(register_check(t, now - 10) == 0);
    teardown(t);

    /* 11. send budget: at the budget send_cb refuses without touching the (absent) TLS context */
    t = mk(h_defer);
    t->sent_iter = t->cfg.send_budget_bytes;
    CHECK(send_cb(t->h2, (const uint8_t *)"x", 1, 0, t) == NGHTTP2_ERR_WOULDBLOCK && t->budget_hit);
    teardown(t);

    /* 12. response header rules incl. token names */
    {
        cft_response_t r;
        res_init(&r);
        CHECK(cft_res_header(&r, "X-Ok_1.~", "v") == 0);
        CHECK(cft_res_header(&r, "bad name", "v") == CFT_ERR_ARG);
        CHECK(cft_res_header(&r, "a:b", "v") == CFT_ERR_ARG);
        CHECK(cft_res_header(&r, "a\"b", "v") == CFT_ERR_ARG);
        CHECK(cft_res_header(&r, "X-Y", "a\r\nb") == CFT_ERR_ARG);
        CHECK(cft_res_header(&r, "X-Y", "a\x01" "b") == CFT_ERR_ARG);
        CHECK(cft_res_header(&r, "X-Y", "a\x0b" "b") == CFT_ERR_ARG);
        CHECK(cft_res_header(&r, "X-Y", "a\x1f" "b") == CFT_ERR_ARG);
        CHECK(cft_res_header(&r, "X-Y", "a\x7f" "b") == CFT_ERR_ARG);
        CHECK(cft_res_header(&r, "X-Tab", "a\tb") == 0);
        CHECK(cft_res_header(&r, ":status", "200") == CFT_ERR_ARG);
        CHECK(cft_res_header(&r, "cf-cloudflared-x", "1") == CFT_ERR_ARG);
        CHECK(cft_res_header(&r, "Content-Length", "12x") == CFT_ERR_ARG);
        CHECK(cft_res_header(&r, "Content-Length", "12") == 0 && r.nhdrs == 2);
        res_free(&r);
    }

    /* 13. Request-Header-Iterator: cft_req_header_count & cft_req_header_at */
    {
        t = mk(h_hdr_iter);
        nghttp2_nv nv[] = {
            NV(":method", "GET"), NV(":path", "/hdrs"), NV(":scheme", "https"), NV(":authority", "x"),
            NV("x-one", "1"), NV("x-two", "two"), NV("x-empty", ""),
        };
        id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        pump(t);
        CHECK(handler_calls == 1 && got_status[id] == 200);
        teardown(t);
    }

    /* 14. Streaming request body larger than max_request_body (32 KiB with max_request_body = 1024) */
    {
        t = mk(h_rb_stream);
        t->cfg.max_request_body = 1024;
        t->cfg.req_body_begin = rb_begin;
        t->cfg.req_body_chunk = rb_chunk;
        t->cfg.req_body_cleanup = rb_cleanup;
        memset(&g_rb_ctx, 0, sizeof(g_rb_ctx));
        g_rb_begin_calls = 0;
        g_rb_return_null = false;
        g_rb_cleanups = 0;
        id = post_upload(t, 32768, false);
        CHECK(g_rb_begin_calls == 1);
        CHECK(g_rb_ctx.bytes == 32768 && !g_rb_ctx.mismatch);
        CHECK(handler_calls == 1 && got_status[id] == 200 && closed_cli[id]);
        CHECK(g_rb_cleanups == 1 && g_rb_ctx.cleanups == 1 && !t->streams);
        teardown(t);
    }

    /* 15. req_body_begin returning NULL falls back to normal buffering (and 413 if > max_request_body) */
    {
        t = mk(h_rb_stream);
        t->cfg.max_request_body = 1024;
        t->cfg.req_body_begin = rb_begin;
        t->cfg.req_body_chunk = rb_chunk;
        t->cfg.req_body_cleanup = rb_cleanup;
        memset(&g_rb_ctx, 0, sizeof(g_rb_ctx));
        g_rb_begin_calls = 0;
        g_rb_return_null = true;
        g_rb_cleanups = 0;

        /* 15a: <= max_request_body succeeds with buffered body */
        id = post_upload(t, 512, false);
        CHECK(g_rb_begin_calls == 1 && g_rb_ctx.bytes == 0 && g_rb_cleanups == 0);
        CHECK(handler_calls == 1 && got_body[0] == 512 && got_status[id] == 200);

        /* 15b: > max_request_body gets 413 */
        id = post_upload(t, 2048, false);
        CHECK(g_rb_begin_calls == 2 && g_rb_ctx.bytes == 0 && g_rb_cleanups == 0);
        CHECK(handler_calls == 1 && got_status[id] == 413);
        teardown(t);
    }

    /* 16. req_body_chunk returning -1 resets stream (NGHTTP2_INTERNAL_ERROR), skips handler, calls cleanup once */
    {
        t = mk(h_rb_stream);
        t->cfg.max_request_body = 1024;
        t->cfg.req_body_begin = rb_begin;
        t->cfg.req_body_chunk = rb_chunk;
        t->cfg.req_body_cleanup = rb_cleanup;
        memset(&g_rb_ctx, 0, sizeof(g_rb_ctx));
        g_rb_ctx.abort_after = 2000;
        g_rb_begin_calls = 0;
        g_rb_return_null = false;
        g_rb_cleanups = 0;
        id = post_upload(t, 8192, false);
        CHECK(g_rb_begin_calls == 1);
        CHECK(handler_calls == 0);
        CHECK(closed_cli[id] && closed_err[id] == NGHTTP2_INTERNAL_ERROR);
        CHECK(g_rb_cleanups == 1 && g_rb_ctx.cleanups == 1 && !t->streams);
        teardown(t);
    }

    /* 17. Client RST_STREAM(CANCEL) mid-upload calls req_body_cleanup once and does NOT call handler */
    {
        t = mk(h_rb_stream);
        t->cfg.max_request_body = 1024;
        t->cfg.req_body_begin = rb_begin;
        t->cfg.req_body_chunk = rb_chunk;
        t->cfg.req_body_cleanup = rb_cleanup;
        memset(&g_rb_ctx, 0, sizeof(g_rb_ctx));
        g_rb_begin_calls = 0;
        g_rb_return_null = false;
        g_rb_cleanups = 0;
        id = post_upload(t, 8192, true);
        CHECK(g_rb_begin_calls == 1 && g_rb_ctx.bytes > 0 && handler_calls == 0 && g_rb_cleanups == 0);
        CHECK(t->streams != NULL);
        nghttp2_submit_rst_stream(cli, 0, id, NGHTTP2_CANCEL);
        pump(t);
        CHECK(handler_calls == 0 && g_rb_cleanups == 1 && g_rb_ctx.cleanups == 1 && !t->streams);
        teardown(t);
    }

    /* 18. WebSocket: ws_open == NULL -> 502 */
    {
        t = mk(h_count);
        id = ws_open_stream(t, "/ws");
        CHECK(got_status[id] == 502);
        CHECK(strcmp(got_meta[id], "{\"src\":\"cloudflared\"}") == 0);
        CHECK(got_end_stream[id]);
        CHECK(handler_calls == 0);
        teardown(t);
    }

    /* 19. WebSocket: accepted, bidirectional echo, cft_ws_close(), END_STREAM, ws_close once */
    {
        t = mk(h_count);
        t->cfg.ws_open = ws_on_open;
        t->cfg.ws_data = ws_on_data;
        t->cfg.ws_close = ws_on_close;
        memset(&g_ws_ctx, 0, sizeof(g_ws_ctx));
        g_ws_reject = false;
        g_ws_reject_status = 0;
        g_ws_echo = true;
        g_ws_handle = NULL;

        id = ws_open_stream(t, "/ws");
        CHECK(g_ws_handle != NULL);
        CHECK(got_status[id] == 200);
        CHECK(!got_clen_hdr[id]);
        CHECK(!got_end_stream[id]);
        CHECK(strcmp(got_meta[id], "{\"src\":\"origin\"}") == 0);
        CHECK(strstr(got_resp_hdrs[id], "U2VjLVdlYlNvY2tldC1BY2NlcHQ:") != NULL); /* base64("Sec-WebSocket-Accept") */
        CHECK(inflight(t) == 1);

        /* Client sends two DATA frames; ws_data echoes via cft_ws_send() */
        const char *m1 = "hello ";
        g_ws_cli_tx = (const uint8_t *)m1;
        g_ws_cli_tx_len = strlen(m1);
        g_ws_cli_tx_sent = 0;
        nghttp2_session_resume_data(cli, id);
        pump(t);
        poll_streams(t, false);
        pump(t);
        CHECK(cli_rx_len == 6 && memcmp(cli_rx, "hello ", 6) == 0 && !got_end_stream[id]);

        const char *m2 = "world";
        g_ws_cli_tx = (const uint8_t *)m2;
        g_ws_cli_tx_len = strlen(m2);
        g_ws_cli_tx_sent = 0;
        nghttp2_session_resume_data(cli, id);
        pump(t);
        poll_streams(t, false);
        pump(t);
        CHECK(cli_rx_len == 11 && memcmp(cli_rx, "hello world", 11) == 0 && !got_end_stream[id]);
        CHECK(g_ws_ctx.rx_bytes == 11 && g_ws_ctx.close_calls == 0);

        /* Server closes its half via cft_ws_close() */
        cft_ws_close(g_ws_handle);
        CHECK(cft_ws_send(g_ws_handle, "after", 5) == CFT_ERR_GONE);
        poll_streams(t, false);
        pump(t);
        CHECK(got_end_stream[id]);
        CHECK(!closed_cli[id]); /* client has not half-closed yet */

        /* Client sends END_STREAM -> full close -> ws_close runs once */
        g_ws_cli_tx_len = g_ws_cli_tx_sent = 0;
        g_ws_cli_eof = true;
        nghttp2_session_resume_data(cli, id);
        pump(t);
        CHECK(closed_cli[id]);
        CHECK(g_ws_ctx.close_calls == 1 && g_ws_ctx.gone_in_close == CFT_ERR_GONE);
        CHECK(inflight(t) == 0 && t->streams == NULL);
        teardown(t);
    }

    /* 20. WebSocket: rejected by ws_open (returns NULL with status 403) -> 403, ws_close not called */
    {
        t = mk(h_count);
        t->cfg.ws_open = ws_on_open;
        t->cfg.ws_data = ws_on_data;
        t->cfg.ws_close = ws_on_close;
        memset(&g_ws_ctx, 0, sizeof(g_ws_ctx));
        g_ws_reject = true;
        g_ws_reject_status = 403;
        g_ws_echo = false;

        id = ws_open_stream(t, "/ws-deny");
        CHECK(got_status[id] == 403);
        CHECK(strcmp(got_meta[id], "{\"src\":\"origin\"}") == 0);
        CHECK(got_end_stream[id]);
        CHECK(g_ws_ctx.close_calls == 0 && g_ws_ctx.data_calls == 0);

        /* Returning NULL without changing status sends 502 with cloudflared meta */
        g_ws_reject_status = 0;
        id = ws_open_stream(t, "/ws-deny-default");
        CHECK(got_status[id] == 502);
        CHECK(strcmp(got_meta[id], "{\"src\":\"cloudflared\"}") == 0);
        CHECK(got_end_stream[id]);
        CHECK(g_ws_ctx.close_calls == 0 && g_ws_ctx.data_calls == 0);
        teardown(t);
    }

    /* 21. WebSocket: reset by edge (RST_STREAM CANCEL) -> ws_close called once, no leaks */
    {
        t = mk(h_count);
        t->cfg.ws_open = ws_on_open;
        t->cfg.ws_data = ws_on_data;
        t->cfg.ws_close = ws_on_close;
        memset(&g_ws_ctx, 0, sizeof(g_ws_ctx));
        g_ws_reject = false;
        g_ws_echo = false;
        g_ws_handle = NULL;

        id = ws_open_stream(t, "/ws-rst");
        CHECK(got_status[id] == 200 && g_ws_handle != NULL);

        /* Also verify 64 KiB outbound cap returns CFT_ERR_NOMEM */
        uint8_t big[4096];
        memset(big, 'a', sizeof(big));
        for (int i = 0; i < 16; i++) CHECK(cft_ws_send(g_ws_handle, big, sizeof(big)) == 0);
        CHECK(cft_ws_send(g_ws_handle, "x", 1) == CFT_ERR_NOMEM);

        nghttp2_submit_rst_stream(cli, 0, id, NGHTTP2_CANCEL);
        pump(t);
        CHECK(g_ws_ctx.close_calls == 1 && g_ws_ctx.gone_in_close == CFT_ERR_GONE);
        CHECK(t->streams == NULL);
        teardown(t);
    }

    /* 22. WebSocket: edge half-closes (DATA with END_STREAM) -> server closes cleanly and ws_close runs once */
    {
        t = mk(h_count);
        t->cfg.ws_open = ws_on_open;
        t->cfg.ws_data = ws_on_data;
        t->cfg.ws_close = ws_on_close;
        memset(&g_ws_ctx, 0, sizeof(g_ws_ctx));
        g_ws_reject = false;
        g_ws_echo = true;

        id = ws_open_stream(t, "/ws-half");
        CHECK(got_status[id] == 200);
        const char *m = "bye";
        g_ws_cli_tx = (const uint8_t *)m;
        g_ws_cli_tx_len = strlen(m);
        g_ws_cli_tx_sent = 0;
        g_ws_cli_eof = true;
        nghttp2_session_resume_data(cli, id);
        pump(t);
        CHECK(cli_rx_len == 3 && memcmp(cli_rx, "bye", 3) == 0);
        CHECK(got_end_stream[id] && closed_cli[id]);
        CHECK(g_ws_ctx.close_calls == 1 && t->streams == NULL);
        teardown(t);
    }

    /* 23. WebSocket: cross-thread cft_ws_send() + cft_ws_close() woken up by poll_streams() */
    {
        t = mk(h_count);
        t->cfg.ws_open = ws_on_open;
        t->cfg.ws_data = ws_on_data;
        t->cfg.ws_close = ws_on_close;
        memset(&g_ws_ctx, 0, sizeof(g_ws_ctx));
        g_ws_reject = false;
        g_ws_echo = false;
        g_ws_handle = NULL;

        id = ws_open_stream(t, "/ws-thread");
        CHECK(got_status[id] == 200 && g_ws_handle != NULL);

        /* Spawn a worker thread that sends a message and closes the WebSocket */
        pthread_t th;
        void *rv = NULL;
        CHECK(pthread_create(&th, NULL, ws_worker_thread, g_ws_handle) == 0);
        pthread_join(th, &rv);
        CHECK((int)(intptr_t)rv == 0);

        poll_streams(t, false);
        pump(t);
        CHECK(cli_rx_len == 11 && memcmp(cli_rx, "from-thread", 11) == 0);
        CHECK(got_end_stream[id]);

        g_ws_cli_tx_len = g_ws_cli_tx_sent = 0;
        g_ws_cli_eof = true;
        nghttp2_session_resume_data(cli, id);
        pump(t);
        CHECK(closed_cli[id] && g_ws_ctx.close_calls == 1 && !t->streams);
        teardown(t);
    }

    /* 24. WebSocket refcounting (F1): cft_ws_ref() keeps handle alive across stream close, send returns GONE, unref frees cleanly */
    {
        t = mk(h_count);
        t->cfg.ws_open = ws_on_open;
        t->cfg.ws_data = ws_on_data;
        t->cfg.ws_close = ws_on_close;
        memset(&g_ws_ctx, 0, sizeof(g_ws_ctx));
        g_ws_reject = false;
        g_ws_echo = false;
        g_ws_handle = NULL;

        id = ws_open_stream(t, "/ws-ref");
        CHECK(got_status[id] == 200 && g_ws_handle != NULL);
        cft_ws_t *held = g_ws_handle;
        cft_ws_ref(held);
        CHECK(held->refs == 2);

        /* Close the stream while the external sender still holds a ref */
        nghttp2_submit_rst_stream(cli, 0, id, NGHTTP2_CANCEL);
        pump(t);
        CHECK(g_ws_ctx.close_calls == 1 && !t->streams);
        CHECK(held->refs == 1 && held->closed);

        /* Sender sees CFT_ERR_GONE without UAF, cft_ws_close is a safe no-op, unref frees cleanly */
        CHECK(cft_ws_send(held, "late", 4) == CFT_ERR_GONE);
        cft_ws_close(held);
        cft_ws_unref(held);
        cft_ws_ref(NULL);
        cft_ws_unref(NULL);
        teardown(t);
    }

    /* 25. NULL-argument safety across the public C API (F8) */
    {
        CHECK(cft_tunnel_new(NULL) == NULL);
        CHECK(cft_tunnel_run(NULL) == CFT_ERR_ARG);
        CHECK(strcmp(cft_req_method(NULL), "") == 0);
        CHECK(strcmp(cft_req_path(NULL), "/") == 0);
        CHECK(strcmp(cft_req_host(NULL), "") == 0);
        CHECK(cft_req_header(NULL, "host") == NULL);
        cft_request_t empty_req;
        memset(&empty_req, 0, sizeof(empty_req));
        CHECK(cft_req_header(&empty_req, NULL) == NULL);
        size_t blen = 42;
        CHECK(cft_req_body(NULL, &blen) == NULL && blen == 0);
        CHECK(cft_req_body(NULL, NULL) == NULL);
        cft_res_status(NULL, 200);
        CHECK(cft_res_header(NULL, "X-Test", "1") == CFT_ERR_ARG);
        CHECK(cft_res_write(NULL, "hi", 2) == CFT_ERR_ARG);
        cft_response_t r;
        res_init(&r);
        CHECK(cft_res_write(&r, NULL, 4) == CFT_ERR_ARG);
        CHECK(cft_res_write(&r, NULL, 0) == 0);
        CHECK(cft_res_print(NULL, "hi") == CFT_ERR_ARG);
        CHECK(cft_res_print(&r, NULL) == CFT_ERR_ARG);
        CHECK(cft_res_stream(NULL, rd, NULL) == CFT_ERR_ARG);
        cft_res_stream_cleanup(NULL, cl);
        CHECK(cft_res_defer(NULL) == NULL);
        CHECK(cft_deferred_response(NULL) == NULL);
        CHECK(cft_deferred_complete(NULL) == CFT_ERR_ARG);
        res_free(&r);
    }

    /* 26. Control stream & Cap'n Proto RPC state machine: Bootstrap -> Register -> Call -> Unregister, plus 2nd control refusal */
    {
        uint8_t msg[512];
        size_t mlen;
        cft_capr_msg_t cm;
        cft_rpc_msg_t rm;

        t = mk_ctrl();
        id = ctrl_open_stream(t);
        CHECK(got_status[id] == 200);
        CHECK(t->ctrl_stream == id && t->rpc == RPC_BOOTSTRAP_SENT);
        long fn = cft_capr_frame(cli_rx, cli_rx_len, &cm);
        CHECK(fn > 0 && (size_t)fn == cli_rx_len);
        CHECK(cft_rpc_parse(&cm, &rm) && rm.which == CFT_MSG_BOOTSTRAP && rm.id == Q_BOOTSTRAP);

        /* Second control stream while one is active -> RST_STREAM(REFUSED_STREAM) */
        nghttp2_nv dup_nv[] = {
            NV(":method", "GET"), NV(":path", "/"), NV(":scheme", "https"), NV(":authority", "x"),
            NV("cf-cloudflared-proxy-connection-upgrade", "control-stream"),
        };
        int32_t id2 = nghttp2_submit_request2(cli, NULL, dup_nv, sizeof(dup_nv) / sizeof(dup_nv[0]), NULL, NULL);
        pump(t);
        CHECK(closed_cli[id2] && closed_err[id2] == NGHTTP2_REFUSED_STREAM);
        CHECK(t->ctrl_stream == id);

        /* Bootstrap Return with senderHosted export_id=7 -> Finish + registerConnection Call */
        mlen = build_bootstrap_return(msg, sizeof(msg), 7);
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_REGISTER_SENT && t->import_id == 7);
        long n1 = cft_capr_frame(cli_rx, cli_rx_len, &cm);
        CHECK(n1 > 0 && cft_rpc_parse(&cm, &rm) && rm.which == CFT_MSG_FINISH);
        long n2 = cft_capr_frame(cli_rx + n1, cli_rx_len - (size_t)n1, &cm);
        CHECK(n2 > 0 && (size_t)(n1 + n2) == cli_rx_len);
        CHECK(cft_rpc_parse(&cm, &rm) && rm.which == CFT_MSG_CALL && rm.id == Q_REGISTER);

        /* registerConnection success Return -> RPC_REGISTERED and attempts reset to 0 */
        static const uint8_t cuuid[16] = {0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
        mlen = build_register_return_ok(msg, sizeof(msg), cuuid, "sjc01", true);
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_REGISTERED && t->attempts == 0 && !t->fatal);

        /* Incoming CFT_MSG_CALL from edge -> tunnel replies with Return exception */
        mlen = build_edge_call(msg, sizeof(msg), 99);
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        fn = cft_capr_frame(cli_rx, cli_rx_len, &cm);
        CHECK(fn > 0 && (size_t)fn == cli_rx_len);
        CHECK(cft_rpc_parse(&cm, &rm) && rm.which == CFT_MSG_RETURN && rm.id == 99 && rm.is_exception);

        /* begin_stop() while RPC_REGISTERED -> sends unregisterConnection, Return transitions to RPC_DONE */
        cli_rx_len = 0;
        begin_stop(t);
        pump(t);
        CHECK(t->rpc == RPC_UNREGISTER_SENT);
        fn = cft_capr_frame(cli_rx, cli_rx_len, &cm);
        CHECK(fn > 0 && (size_t)fn == cli_rx_len);
        CHECK(cft_rpc_parse(&cm, &rm) && rm.which == CFT_MSG_CALL && rm.id == Q_UNREGISTER);

        mlen = build_unregister_return(msg, sizeof(msg));
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_DONE);
        teardown(t);
    }

    /* 27. Control stream: CFT_MSG_ABORT from edge -> CFT_ERR_PROTOCOL */
    {
        uint8_t msg[256];
        t = mk_ctrl();
        id = ctrl_open_stream(t);
        size_t mlen = build_edge_abort(msg, sizeof(msg), "edge abort");
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->fatal == CFT_ERR_PROTOCOL);
        teardown(t);
    }

    /* 28. Control stream: registerConnection retryable (clamped retry_after) and fatal errors */
    {
        uint8_t msg[512];
        size_t mlen;

        /* 28a: retryable error with huge retry_after_ns -> CFT_ERR_REGISTER, clamped to MAX_RETRY_AFTER_MS */
        t = mk_ctrl();
        id = ctrl_open_stream(t);
        mlen = build_bootstrap_return(msg, sizeof(msg), 7);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_REGISTER_SENT);
        mlen = build_register_return_err(msg, sizeof(msg), "busy", (int64_t)MAX_RETRY_AFTER_MS * 1000000LL * 10LL, true);
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->fatal == CFT_ERR_REGISTER);
        CHECK(cft_tunnel_should_retry(t) == true);
        CHECK(cft_tunnel_retry_after_ms(t) == MAX_RETRY_AFTER_MS);
        teardown(t);

        /* 28b: fatal error (should_retry == false) -> CFT_ERR_FATAL, should_retry == false */
        t = mk_ctrl();
        id = ctrl_open_stream(t);
        mlen = build_bootstrap_return(msg, sizeof(msg), 7);
        ctrl_send(t, id, msg, mlen);
        mlen = build_register_return_err(msg, sizeof(msg), "invalid token", 0, false);
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->fatal == CFT_ERR_FATAL);
        CHECK(cft_tunnel_should_retry(t) == false);
        teardown(t);
    }

    /* 29. Remote config push (ST_CONFIG / config_version()) */
    {
        t = mk(h_count);

        /* Valid top-level version (ignores nested "version":99) */
        const char *ok_js = "{\"version\":42,\"config\":{\"version\":99}}";
        id = config_push(t, ok_js, strlen(ok_js));
        CHECK(got_status[id] == 200);
        const char *want = "{\"lastAppliedVersion\":42,\"err\":null}";
        CHECK(cli_rx_len == strlen(want) && memcmp(cli_rx, want, cli_rx_len) == 0);

        /* Missing top-level version / malformed JSON -> 400 */
        const char *nested_only = "{\"config\":{\"version\":99}}";
        id = config_push(t, nested_only, strlen(nested_only));
        CHECK(got_status[id] == 400);

        const char *malformed = "not json";
        id = config_push(t, malformed, strlen(malformed));
        CHECK(got_status[id] == 400);

        /* Truncated escape at end of buffer ("abc\) -> false safely without OOB read (ASan-checked) */
        char *trunc = malloc(5);
        CHECK(trunc);
        memcpy(trunc, "\"abc\\", 5);
        long ver = -1;
        CHECK(!config_version(trunc, 5, &ver));
        free(trunc);

        id = config_push(t, "\"abc\\", 5);
        CHECK(got_status[id] == 400);

        /* F-22: "version" as a string value before the real "version" key */
        const char *val_first = "{\"type\":\"version\",\"version\":2}";
        ver = -1;
        CHECK(config_version(val_first, strlen(val_first), &ver) && ver == 2);

        /* F-22: JSON whitespace (\n, \t, \r, ' ') around key and ':' */
        const char *ws_js = "{\n\t\"version\"\r\n:\t 42 }";
        ver = -1;
        CHECK(config_version(ws_js, strlen(ws_js), &ver) && ver == 42);

        /* F-22: Missing ':' after "version" key -> false */
        const char *no_colon = "{\"version\" 2}";
        ver = -1;
        CHECK(!config_version(no_colon, strlen(no_colon), &ver));

        teardown(t);
    }

    /* 30. ST_TCP refusal: cf-cloudflared-proxy-src -> RST_STREAM(REFUSED_STREAM) */
    {
        t = mk(h_count);
        nghttp2_nv nv[] = {
            NV(":method", "GET"), NV(":path", "/"), NV(":scheme", "https"), NV(":authority", "x"),
            NV("cf-cloudflared-proxy-src", "10.0.0.1:1234"),
        };
        id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        pump(t);
        CHECK(closed_cli[id] && closed_err[id] == NGHTTP2_REFUSED_STREAM);
        CHECK(handler_calls == 0);
        teardown(t);
    }

    /* 31. HTTP/2 trailer HEADERS on an open stream are ignored by on_header() */
    {
        t = mk(h_trailer);
        nghttp2_nv nv[] = {
            NV(":method", "POST"), NV(":path", "/trailer"), NV(":scheme", "https"), NV(":authority", "x"),
            NV("x-init", "1"),
        };
        nghttp2_data_provider2 dp = {.read_callback = up_prov};
        up_target = 16;
        up_sent = 0;
        up_defer = true;
        id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), &dp, NULL);
        pump(t);
        CHECK(t->streams && t->streams->id == id);
        CHECK(t->streams->type == ST_HTTP && t->streams->req.nhdrs == 1);
        CHECK(handler_calls == 0);

        nghttp2_nv trailers[] = {
            NV("cf-cloudflared-proxy-connection-upgrade", "websocket"),
            NV("cf-cloudflared-proxy-src", "10.0.0.1:1234"),
            NV("x-trailer", "ignored"),
        };
        CHECK(nghttp2_submit_trailer(cli, id, trailers, sizeof(trailers) / sizeof(trailers[0])) == 0);
        up_defer = false;
        CHECK(nghttp2_session_resume_data(cli, id) == 0);
        pump(t);
        CHECK(handler_calls == 1);
        CHECK(got_status[id] == 200 && got_end_stream[id]);
        CHECK(!t->streams);
        teardown(t);
    }

    /* 32. > MAX_REQ_HEADERS (64) non-pseudo headers -> 431 without invoking handler, req_body_begin, or ws_open */
    {
        t = mk(h_count);
        t->cfg.req_body_begin = rb_begin;
        t->cfg.req_body_chunk = rb_chunk;
        t->cfg.req_body_cleanup = rb_cleanup;
        t->cfg.ws_open = ws_on_open;
        t->cfg.ws_close = ws_on_close;
        g_rb_begin_calls = 0;
        g_ws_reject = false;
        g_ws_handle = NULL;
        memset(&g_ws_ctx, 0, sizeof(g_ws_ctx));

        char hnames[MAX_REQ_HEADERS + 1][16];
        nghttp2_nv nv[4 + MAX_REQ_HEADERS + 2]; /* 4 pseudo + up to 65 headers + optional ws upgrade */
        nv[0] = (nghttp2_nv)NV(":method", "GET");
        nv[1] = (nghttp2_nv)NV(":path", "/hdrs");
        nv[2] = (nghttp2_nv)NV(":scheme", "https");
        nv[3] = (nghttp2_nv)NV(":authority", "x");
        for (int i = 0; i < MAX_REQ_HEADERS + 1; i++) {
            int len = snprintf(hnames[i], sizeof(hnames[i]), "x-h-%d", i);
            nv[4 + i] = (nghttp2_nv){(uint8_t *)hnames[i], (uint8_t *)"v", (size_t)len, 1, NGHTTP2_NV_FLAG_NONE};
        }

        /* 32a: Exactly MAX_REQ_HEADERS (64) non-pseudo headers succeeds (200) */
        id = nghttp2_submit_request2(cli, NULL, nv, 4 + MAX_REQ_HEADERS, NULL, NULL);
        pump(t);
        CHECK(got_status[id] == 200 && handler_calls == 1);

        /* 32b: MAX_REQ_HEADERS + 1 (65) non-pseudo headers on GET -> 431, handler not called */
        id = nghttp2_submit_request2(cli, NULL, nv, 4 + MAX_REQ_HEADERS + 1, NULL, NULL);
        pump(t);
        CHECK(got_status[id] == 431 && handler_calls == 1);

        /* 32c: MAX_REQ_HEADERS + 1 on POST with body -> 431, req_body_begin & handler not called */
        nv[0] = (nghttp2_nv)NV(":method", "POST");
        nghttp2_data_provider2 dp = {.read_callback = up_prov};
        up_target = 16;
        up_sent = 0;
        up_defer = false;
        id = nghttp2_submit_request2(cli, NULL, nv, 4 + MAX_REQ_HEADERS + 1, &dp, NULL);
        pump(t);
        CHECK(got_status[id] == 431 && g_rb_begin_calls == 0 && handler_calls == 1);

        /* 32d: MAX_REQ_HEADERS + 1 on WebSocket -> 431, ws_open not called */
        nv[0] = (nghttp2_nv)NV(":method", "GET");
        nv[4 + MAX_REQ_HEADERS + 1] = (nghttp2_nv)NV("cf-cloudflared-proxy-connection-upgrade", "websocket");
        id = nghttp2_submit_request2(cli, NULL, nv, 4 + MAX_REQ_HEADERS + 2, NULL, NULL);
        pump(t);
        CHECK(got_status[id] == 431 && g_ws_ctx.ws == NULL && g_ws_handle == NULL && handler_calls == 1);

        teardown(t);
    }

    /* 33. addr_connect_budget_ms(): fair per-address connect budget */
    {
        CHECK(addr_connect_budget_ms(15000, 1) == 15000);
        CHECK(addr_connect_budget_ms(15000, 2) == 7500);
        CHECK(addr_connect_budget_ms(15000, 8) == 2500);
        CHECK(addr_connect_budget_ms(3000, 2) == 2500);
        CHECK(addr_connect_budget_ms(1000, 2) == 500);
        CHECK(addr_connect_budget_ms(1, 4) == 1);
        CHECK(addr_connect_budget_ms(0, 2) == 0);
    }

    /* 34. Cross-thread cft_tunnel_stop(): atomic release/acquire visibility and latched-run consumption */
    {
        cft_tunnel_stop(NULL);
        t = mk(h_count);
        pthread_t th;
        CHECK(pthread_create(&th, NULL, stop_thread, t) == 0);
        while (!atomic_load_explicit(&t->stop_requested, memory_order_acquire)) {
        }
        CHECK(pthread_join(th, NULL) == 0);
        CHECK(cft_tunnel_run(t) == 0);
        CHECK(atomic_load_explicit(&t->stop_requested, memory_order_acquire) == 0);
        teardown(t);
    }

    /* 35. F-16: ctrl_out zeroization on ctrl_read_cb() consume and buf_append_ex() / buf_free_zeroize() */
    {
        t = mk(h_count);
        static const uint8_t secret_payload[300] = {
            0xA5, 0x5A, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        };
        CHECK(buf_append_ex(&t->ctrl_out, secret_payload, 200, true));
        CHECK(buf_append_ex(&t->ctrl_out, secret_payload, sizeof(secret_payload), true)); /* forces growth > 256 */
        CHECK(t->ctrl_out.len == 500);

        nghttp2_data_source src = {.ptr = t};
        uint32_t flags = 0;
        uint8_t out[128];

        /* Partial read: first 128 bytes must be zeroized in t->ctrl_out.p, remaining bytes intact */
        nghttp2_ssize n = ctrl_read_cb(t->h2, 1, out, sizeof(out), &flags, &src, NULL);
        CHECK(n == 128);
        CHECK(memcmp(out, secret_payload, 128) == 0);
        for (size_t i = 0; i < 128; i++) CHECK(t->ctrl_out.p[i] == 0);
        CHECK(t->ctrl_out_sent == 128);
        CHECK(memcmp(t->ctrl_out.p + 200, secret_payload, 8) == 0);

        /* Drain remaining 372 bytes: all 500 bytes in t->ctrl_out.p must be zeroized */
        uint8_t *old_p = t->ctrl_out.p;
        uint8_t out2[400];
        n = ctrl_read_cb(t->h2, 1, out2, sizeof(out2), &flags, &src, NULL);
        CHECK(n == 372);
        CHECK(t->ctrl_out.len == 0 && t->ctrl_out_sent == 0);
        for (size_t i = 0; i < 500; i++) CHECK(old_p[i] == 0);

        buf_free_zeroize(&t->ctrl_out);
        CHECK(t->ctrl_out.p == NULL && t->ctrl_out.len == 0 && t->ctrl_out.cap == 0);
        teardown(t);
    }

    /* 36. F-20 (Parts 2 & 3): handle_return() RPC state checks and ctrl_recv() stops on t->fatal */
    {
        uint8_t msg[512];
        size_t mlen;
        cft_capr_msg_t cm;
        cft_rpc_msg_t rm;
        static const uint8_t cuuid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};

        /* Part 2: unexpected / duplicate Return frames do not corrupt t->rpc or send Finish */
        t = mk_ctrl();
        id = ctrl_open_stream(t);
        CHECK(t->rpc == RPC_BOOTSTRAP_SENT);
        cli_rx_len = 0;

        /* Q_REGISTER / Q_UNREGISTER while RPC_BOOTSTRAP_SENT -> ignored */
        mlen = build_register_return_ok(msg, sizeof(msg), cuuid, "sjc01", false);
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_BOOTSTRAP_SENT && !t->fatal && cli_rx_len == 0);

        mlen = build_unregister_return(msg, sizeof(msg));
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_BOOTSTRAP_SENT && !t->fatal && cli_rx_len == 0);

        /* Valid bootstrap -> RPC_REGISTER_SENT, import_id = 7 */
        mlen = build_bootstrap_return(msg, sizeof(msg), 7);
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_REGISTER_SENT && t->import_id == 7);
        cli_rx_len = 0;

        /* Duplicate Q_BOOTSTRAP while RPC_REGISTER_SENT -> ignored, import_id unchanged */
        mlen = build_bootstrap_return(msg, sizeof(msg), 99);
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_REGISTER_SENT && t->import_id == 7 && !t->fatal && cli_rx_len == 0);

        /* Valid register -> RPC_REGISTERED */
        mlen = build_register_return_ok(msg, sizeof(msg), cuuid, "sjc01", false);
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_REGISTERED && !t->fatal);
        cli_rx_len = 0;

        /* Duplicate Q_REGISTER (even error) and unexpected Q_UNREGISTER while RPC_REGISTERED -> ignored */
        mlen = build_register_return_err(msg, sizeof(msg), "late", 0, false);
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_REGISTERED && !t->fatal && cli_rx_len == 0);

        mlen = build_unregister_return(msg, sizeof(msg));
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_REGISTERED && !t->fatal && cli_rx_len == 0);
        teardown(t);

        /* Part 3: multiple buffered RPC frames in ctrl_recv() where first triggers t->fatal */
        t = mk_ctrl();
        id = ctrl_open_stream(t);
        mlen = build_bootstrap_return(msg, sizeof(msg), 7);
        CHECK(mlen > 0);
        ctrl_send(t, id, msg, mlen);
        CHECK(t->rpc == RPC_REGISTER_SENT);
        cli_rx_len = 0;

        uint8_t combined[1024];
        size_t mlen1 = build_register_return_err(combined, sizeof(combined), "fatal", 0, false);
        CHECK(mlen1 > 0);
        size_t mlen2 = build_edge_call(combined + mlen1, sizeof(combined) - mlen1, 123);
        CHECK(mlen2 > 0);
        ctrl_send(t, id, combined, mlen1 + mlen2);

        CHECK(t->fatal == CFT_ERR_FATAL);
        CHECK(t->rpc == RPC_REGISTER_SENT);
        /* Second frame remains unparsed in ctrl_in and was not dispatched */
        CHECK(t->ctrl_in.len == mlen2);
        /* Only the Finish for Q_REGISTER was sent; no Return exception for call 123 */
        long fn = cft_capr_frame(cli_rx, cli_rx_len, &cm);
        CHECK(fn > 0 && (size_t)fn == cli_rx_len);
        CHECK(cft_rpc_parse(&cm, &rm) && rm.which == CFT_MSG_FINISH);
        teardown(t);
    }

    /* 30. Status code clamping (< 200 or > 599 -> 500) and 204/304 no-body responses */
    {
        cft_tunnel_t *t = mk(h_status_edge);
        nghttp2_nv nv99[] = {NV(":method", "GET"), NV(":path", "/s99"), NV(":scheme", "https"), NV(":authority", "x")};
        nghttp2_nv nv199[] = {NV(":method", "GET"), NV(":path", "/s199"), NV(":scheme", "https"), NV(":authority", "x")};
        nghttp2_nv nv600[] = {NV(":method", "GET"), NV(":path", "/s600"), NV(":scheme", "https"), NV(":authority", "x")};
        nghttp2_nv nv204[] = {NV(":method", "GET"), NV(":path", "/s204"), NV(":scheme", "https"), NV(":authority", "x")};
        nghttp2_nv nv304[] = {NV(":method", "GET"), NV(":path", "/s304"), NV(":scheme", "https"), NV(":authority", "x")};

        int32_t id99 = nghttp2_submit_request2(cli, NULL, nv99, 4, NULL, NULL);
        int32_t id199 = nghttp2_submit_request2(cli, NULL, nv199, 4, NULL, NULL);
        int32_t id600 = nghttp2_submit_request2(cli, NULL, nv600, 4, NULL, NULL);
        int32_t id204 = nghttp2_submit_request2(cli, NULL, nv204, 4, NULL, NULL);
        int32_t id304 = nghttp2_submit_request2(cli, NULL, nv304, 4, NULL, NULL);
        pump(t);

        CHECK(got_status[id99] == 500 && got_body[id99] == 7 && got_end_stream[id99]);
        CHECK(got_status[id199] == 500 && got_body[id199] == 7 && got_end_stream[id199]);
        CHECK(got_status[id600] == 500 && got_body[id600] == 7 && got_end_stream[id600]);
        CHECK(got_status[id204] == 204 && got_body[id204] == 0 && !got_clen_hdr[id204] && got_end_stream[id204]);
        CHECK(got_status[id304] == 304 && got_body[id304] == 0 && !got_clen_hdr[id304] && got_end_stream[id304]);
        teardown(t);
    }

    /* 31. Streaming read_fn < 0 (!= CFT_AGAIN) resets the stream and runs cleanup */
    {
        reads = cleanups = 0;
        cft_tunnel_t *t = mk(h_stream_err);
        nghttp2_nv nv[] = {NV(":method", "GET"), NV(":path", "/err"), NV(":scheme", "https"), NV(":authority", "x")};
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, 4, NULL, NULL);
        pump(t);
        CHECK(reads == 1);
        CHECK(cleanups == 1);
        CHECK(got_status[id] == 200);
        CHECK(closed_cli[id] && closed_err[id] == NGHTTP2_INTERNAL_ERROR);
        CHECK(!t->fatal);
        teardown(t);
    }

    buf_free(&wire_s2c);
    puts("harness ok");
    return 0;
}
