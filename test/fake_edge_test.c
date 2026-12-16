/*
 * End-to-end tests against a fake edge on 127.0.0.1: a TLS 1.3 server (self-signed test certificate, see
 * fake_edge_cert.h) with an nghttp2 *client* session, i.e. the roles of the real edge. The library under test runs
 * its real cft_tunnel_run() (connect, TLS, serve loop) against it. Scenarios:
 *   silent    the edge never opens the control stream -> CFT_ERR_TIMEOUT after register_timeout_ms
 *   goaway_e  GOAWAY(ENHANCE_YOUR_CALM) before registration -> CFT_ERR_CLOSED, never CFT_DRAINED
 *   goaway_0  GOAWAY(NO_ERROR) before registration -> CFT_ERR_CLOSED, never CFT_DRAINED
 *   stall     the edge stops reading while the library streams a response -> CFT_ERR_TIMEOUT
 *   throttle  the edge reads a 2 MiB response slowly while it PINGs: every PING must be acked quickly
 * The client socket gets a small SO_SNDBUF (like lwIP) so that kernel buffering does not hide the effect.
 * Registration itself (Cap'n Proto server side) is not simulated here.
 */
#include <errno.h>
#include <netdb.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

static struct addrinfo *g_multi_head = NULL;
static struct addrinfo *g_multi_tail = NULL;
static int g_blackhole_fd = -1;
static int g_blackhole_closed = 0;

static int test_setsockopt(int fd, int level, int opt, const void *v, socklen_t l) {
    int rc = setsockopt(fd, level, opt, v, l);
    if (opt == SO_SNDTIMEO) {
        int b = 8192;
        setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &b, sizeof b);
    }
    return rc;
}

static int test_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    if (node && strcmp(node, "multi.test") == 0) {
        struct addrinfo nh = *hints;
        nh.ai_family = AF_INET;
        nh.ai_flags |= AI_NUMERICHOST;
        struct addrinfo *a1 = NULL, *a2 = NULL;
        if (getaddrinfo("192.0.2.1", service, &nh, &a1) != 0 || !a1) return EAI_FAIL;
        if (getaddrinfo("127.0.0.1", service, &nh, &a2) != 0 || !a2) {
            freeaddrinfo(a1);
            return EAI_FAIL;
        }
        a1->ai_next = a2;
        g_multi_head = a1;
        g_multi_tail = a2;
        *res = a1;
        return 0;
    }
    return getaddrinfo(node, service, hints, res);
}

static void test_freeaddrinfo(struct addrinfo *ai) {
    if (ai && ai == g_multi_head) {
        g_multi_head->ai_next = NULL;
        freeaddrinfo(g_multi_head);
        freeaddrinfo(g_multi_tail);
        g_multi_head = g_multi_tail = NULL;
        return;
    }
    freeaddrinfo(ai);
}

static int test_connect(int fd, const struct sockaddr *addr, socklen_t len) {
    if (addr && addr->sa_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)addr;
        if (ntohl(sin->sin_addr.s_addr) == 0xC0000201u) { /* 192.0.2.1 */
            g_blackhole_fd = fd;
            errno = EINPROGRESS;
            return -1;
        }
    }
    return connect(fd, addr, len);
}

static int test_select(int nfds, fd_set *rfds, fd_set *wfds, fd_set *efds, struct timeval *tv) {
    if (wfds && g_blackhole_fd >= 0 && FD_ISSET(g_blackhole_fd, wfds)) {
        if (tv) {
            struct timeval d = *tv;
            select(0, NULL, NULL, NULL, &d);
        }
        return 0;
    }
    return select(nfds, rfds, wfds, efds, tv);
}

static int test_close(int fd) {
    if (fd >= 0 && fd == g_blackhole_fd) {
        g_blackhole_fd = -1;
        g_blackhole_closed++;
    }
    return close(fd);
}

#define setsockopt test_setsockopt
#define getaddrinfo test_getaddrinfo
#define freeaddrinfo test_freeaddrinfo
#define connect test_connect
#define select test_select
#define close test_close

#include "../src/cftunnel.c"
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>

#include "check.h"
#include "fake_edge_cert.h"

enum { M_SILENT, M_GOAWAY_ERR, M_GOAWAY_NOERR, M_STALL, M_THROTTLE, M_TLS12_ONLY, M_REGISTER };

#define BODY_FIN (2u * 1024 * 1024)

typedef struct {
    int mode;
    int lfd;
    _Atomic int stop;
    /* results */
    size_t body_got;
    bool body_end;
    uint32_t ping_t0[256];
    uint32_t max_ping_ms;
    int pings_sent, pings_acked;
    int32_t ctrl_stream;
    uint8_t ctrl_rx[2048];
    size_t ctrl_rx_len;
    uint8_t ctrl_tx[512];
    size_t ctrl_tx_len;
    size_t ctrl_tx_off;
    int reg_step;
    bool reg_verified;
    mbedtls_ssl_context ssl;
} edge_t;

static nghttp2_ssize edge_send(nghttp2_session *h, const uint8_t *d, size_t l, int f, void *u) {
    (void)h; (void)f;
    edge_t *e = u;
    size_t off = 0;
    while (off < l) {
        int rc = mbedtls_ssl_write(&e->ssl, d + off, l - off);
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (rc < 0) return NGHTTP2_ERR_CALLBACK_FAILURE;
        off += (size_t)rc;
    }
    return (nghttp2_ssize)l;
}

static int edge_data(nghttp2_session *h, uint8_t fl, int32_t id, const uint8_t *d, size_t l, void *u) {
    (void)h; (void)fl;
    edge_t *e = u;
    if (e->mode == M_REGISTER && id == e->ctrl_stream) {
        if (e->ctrl_rx_len + l <= sizeof(e->ctrl_rx)) {
            memcpy(e->ctrl_rx + e->ctrl_rx_len, d, l);
            e->ctrl_rx_len += l;
        }
        return 0;
    }
    e->body_got += l;
    return 0;
}

static nghttp2_ssize edge_ctrl_prov(nghttp2_session *h, int32_t id, uint8_t *buf, size_t len, uint32_t *flags,
                                    nghttp2_data_source *src, void *u) {
    (void)h; (void)id; (void)flags; (void)src;
    edge_t *e = u;
    if (e->ctrl_tx_off >= e->ctrl_tx_len) return NGHTTP2_ERR_DEFERRED;
    size_t n = e->ctrl_tx_len - e->ctrl_tx_off;
    if (n > len) n = len;
    memcpy(buf, e->ctrl_tx + e->ctrl_tx_off, n);
    e->ctrl_tx_off += n;
    return (nghttp2_ssize)n;
}

static void edge_wr64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (i * 8));
}

static size_t edge_build_bootstrap_ret(uint8_t *buf, size_t cap, uint32_t export_id) {
    cft_capb_t b;
    cft_capb_init(&b, buf, cap);
    uint32_t msg = cft_capb_root(&b, 1, 1);
    cft_capb_u16(&b, msg, 0, CFT_MSG_RETURN);
    uint32_t ret = cft_capb_new_struct(&b, cft_capb_ptr(msg, 1, 0), 2, 1);
    cft_capb_u32(&b, ret, 0, Q_BOOTSTRAP);
    cft_capb_u16(&b, ret, 6, 0);
    uint32_t pl = cft_capb_new_struct(&b, cft_capb_ptr(ret, 2, 0), 0, 2);
    edge_wr64(b.buf + 8 + (size_t)pl * 8, 3ULL | (0ULL << 32));
    uint32_t tag_w = b.used;
    memset(b.buf + 8 + (size_t)tag_w * 8, 0, 16);
    b.used += 2;
    int32_t off = (int32_t)tag_w - (int32_t)(pl + 2);
    edge_wr64(b.buf + 8 + (size_t)(pl + 1) * 8, ((uint64_t)((uint32_t)off << 2) | 1ULL) | ((7ULL | (1ULL << 3)) << 32));
    edge_wr64(b.buf + 8 + (size_t)tag_w * 8, (1ULL << 2) | (1ULL << 32));
    cft_capb_u16(&b, tag_w + 1, 0, 1);
    cft_capb_u32(&b, tag_w + 1, 4, export_id);
    return cft_capb_finish(&b);
}

static size_t edge_build_register_ret_ok(uint8_t *buf, size_t cap, const uint8_t uuid[16], const char *loc) {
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
    cft_capb_u16(&b, resp, 0, 1);
    uint32_t det = cft_capb_new_struct(&b, cft_capb_ptr(resp, 1, 0), 1, 2);
    cft_capb_data(&b, cft_capb_ptr(det, 1, 0), uuid, 16);
    cft_capb_text(&b, cft_capb_ptr(det, 1, 1), loc);
    cft_capb_bit(&b, det, 0, true);
    return cft_capb_finish(&b);
}

static int edge_frame(nghttp2_session *h, const nghttp2_frame *fr, void *u) {
    (void)h;
    edge_t *e = u;
    if (fr->hd.type == NGHTTP2_DATA && (fr->hd.flags & NGHTTP2_FLAG_END_STREAM)) e->body_end = true;
    if (fr->hd.type == NGHTTP2_PING && (fr->hd.flags & NGHTTP2_FLAG_ACK)) {
        uint32_t i = fr->ping.opaque_data[0];
        uint32_t ms = cft_now_ms() - e->ping_t0[i];
        if (ms > e->max_ping_ms) e->max_ping_ms = ms;
        e->pings_acked++;
    }
    return 0;
}

static void *edge_thread(void *arg) {
    edge_t *e = arg;
    mbedtls_net_context net;
    mbedtls_net_init(&net);
    mbedtls_entropy_context ent;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_x509_crt crt;
    mbedtls_pk_context pk;
    mbedtls_ssl_config conf;
    mbedtls_entropy_init(&ent);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_x509_crt_init(&crt);
    mbedtls_pk_init(&pk);
    mbedtls_ssl_config_init(&conf);
    mbedtls_ssl_init(&e->ssl);
    CHECK(mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &ent, (const uint8_t *)"edge", 4) == 0);
    CHECK(mbedtls_x509_crt_parse(&crt, (const uint8_t *)FAKE_EDGE_CERT_PEM, sizeof(FAKE_EDGE_CERT_PEM)) == 0);
    CHECK(mbedtls_pk_parse_key(&pk, (const uint8_t *)FAKE_EDGE_KEY_PEM, sizeof(FAKE_EDGE_KEY_PEM), NULL, 0,
                               mbedtls_ctr_drbg_random, &drbg) == 0);
    CHECK(mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT) == 0);
    if (e->mode == M_TLS12_ONLY) {
        mbedtls_ssl_conf_max_tls_version(&conf, MBEDTLS_SSL_VERSION_TLS1_2);
    }
    mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
    CHECK(mbedtls_ssl_conf_own_cert(&conf, &crt, &pk) == 0);
    mbedtls_ssl_conf_read_timeout(&conf, 20);
    CHECK(mbedtls_ssl_setup(&e->ssl, &conf) == 0);

    struct sockaddr_in peer;
    socklen_t pl = sizeof peer;
    struct pollfd pfd = {.fd = e->lfd, .events = POLLIN};
    for (;;) {
        if (e->stop) goto out;
        int pr = poll(&pfd, 1, 50);
        if (pr < 0) {
            if (errno == EINTR) continue;
            goto out;
        }
        if (pr > 0) break;
    }
    net.fd = accept(e->lfd, (struct sockaddr *)&peer, &pl);
    CHECK(net.fd >= 0);
    mbedtls_ssl_set_bio(&e->ssl, &net, mbedtls_net_send, NULL, mbedtls_net_recv_timeout);
    int rc;
    while ((rc = mbedtls_ssl_handshake(&e->ssl)) == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE ||
           rc == MBEDTLS_ERR_SSL_TIMEOUT) {
        if (e->stop) goto out;
    }
    if (rc != 0) {
        log_mbedtls("fake edge handshake", rc);
        goto out;
    }

    nghttp2_session_callbacks *cb;
    nghttp2_session_callbacks_new(&cb);
    nghttp2_session_callbacks_set_send_callback2(cb, edge_send);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, edge_data);
    nghttp2_session_callbacks_set_on_frame_recv_callback(cb, edge_frame);
    nghttp2_session *h2;
    nghttp2_session_client_new(&h2, cb, e);
    nghttp2_session_callbacks_del(cb);
    nghttp2_settings_entry iv[] = {{NGHTTP2_SETTINGS_INITIAL_WINDOW_SIZE, 8u * 1024 * 1024},
                                   {NGHTTP2_SETTINGS_ENABLE_PUSH, 0}};
    nghttp2_submit_settings(h2, NGHTTP2_FLAG_NONE, iv, 2);
    nghttp2_submit_window_update(h2, NGHTTP2_FLAG_NONE, 0, 8 * 1024 * 1024);
    if (e->mode == M_STALL || e->mode == M_THROTTLE) {
        const char *path = e->mode == M_STALL ? "/inf" : "/fin";
        nghttp2_nv nv[] = {NV(":method", "GET"), NV(":path", path), NV(":scheme", "https"), NV(":authority", "x")};
        CHECK(nghttp2_submit_request2(h2, NULL, nv, 4, NULL, NULL) > 0);
    }
    if (e->mode == M_REGISTER) {
        nghttp2_nv nv[] = {NV(":method", "GET"), NV(":path", "/"), NV(":scheme", "https"), NV(":authority", "x"),
                           NV("cf-cloudflared-proxy-connection-upgrade", "control-stream")};
        nghttp2_data_provider2 dp = {.read_callback = edge_ctrl_prov};
        e->ctrl_stream = nghttp2_submit_request2(h2, NULL, nv, 5, &dp, NULL);
        CHECK(e->ctrl_stream > 0);
    }
    if (e->mode == M_GOAWAY_ERR) nghttp2_submit_goaway(h2, NGHTTP2_FLAG_NONE, 0, NGHTTP2_ENHANCE_YOUR_CALM, NULL, 0);
    if (e->mode == M_GOAWAY_NOERR) nghttp2_submit_goaway(h2, NGHTTP2_FLAG_NONE, 0, NGHTTP2_NO_ERROR, NULL, 0);

    uint8_t buf[4096];
    uint32_t last_ping = cft_now_ms();
    uint32_t start = last_ping;
    while (!e->stop && cft_now_ms() - start < 20000) {
        if (nghttp2_session_send(h2) != 0) break;
        if (e->mode == M_STALL && e->body_got > 0) { /* stop reading, keep the socket open until the client gave up */
            usleep(50 * 1000);
            continue;
        }
        if ((e->mode == M_SILENT && cft_now_ms() - last_ping >= 200) ||
            (e->mode == M_THROTTLE && e->body_got > 0 && cft_now_ms() - last_ping >= 300)) {
            if (e->pings_sent < 256) {
                uint8_t od[8] = {(uint8_t)e->pings_sent};
                e->ping_t0[e->pings_sent++] = cft_now_ms();
                nghttp2_submit_ping(h2, NGHTTP2_FLAG_NONE, od);
            }
            last_ping = cft_now_ms();
        }
        int n = mbedtls_ssl_read(&e->ssl, buf, sizeof buf);
        if (n == MBEDTLS_ERR_SSL_TIMEOUT || n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) continue;
        if (n <= 0) break;
        if (nghttp2_session_mem_recv2(h2, buf, (size_t)n) < 0) break;
        if (e->mode == M_REGISTER && e->ctrl_rx_len > 0) {
            cft_capr_msg_t cm;
            cft_rpc_msg_t rm;
            while (e->ctrl_rx_len > 0) {
                long fn = cft_capr_frame(e->ctrl_rx, e->ctrl_rx_len, &cm);
                if (fn <= 0) break;
                CHECK(cft_rpc_parse(&cm, &rm));
                if (e->reg_step == 0 && rm.which == CFT_MSG_BOOTSTRAP && rm.id == Q_BOOTSTRAP) {
                    e->ctrl_tx_len = edge_build_bootstrap_ret(e->ctrl_tx, sizeof(e->ctrl_tx), 7);
                    e->ctrl_tx_off = 0;
                    CHECK(e->ctrl_tx_len > 0);
                    nghttp2_session_resume_data(h2, e->ctrl_stream);
                    e->reg_step = 1;
                } else if (e->reg_step == 1 && rm.which == CFT_MSG_CALL && rm.id == Q_REGISTER) {
                    cft_capr_struct_t msg_st, call_st, target_st, pl_st, params_st, auth_st;
                    CHECK(cft_capr_root(&cm, &msg_st));
                    CHECK(cft_capr_struct(&msg_st, 0, &call_st));
                    CHECK(cft_capr_u16(&call_st, 4) == CFT_RPC_METHOD_REGISTER);
                    CHECK(cft_capr_u64(&call_st, 8) == CFT_RPC_REGISTRATION_IFACE);
                    CHECK(cft_capr_struct(&call_st, 0, &target_st));
                    CHECK(cft_capr_u32(&target_st, 0) == 7);
                    CHECK(cft_capr_struct(&call_st, 1, &pl_st));
                    CHECK(cft_capr_struct(&pl_st, 0, &params_st));
                    CHECK(cft_capr_struct(&params_st, 0, &auth_st));
                    const uint8_t *p = NULL;
                    size_t plen = 0;
                    CHECK(cft_capr_text(&auth_st, 0, &p, &plen) && plen == 6 && memcmp(p, "abc123", 6) == 0);
                    CHECK(cft_capr_data(&auth_st, 1, &p, &plen) && plen == 12 && memcmp(p, "secretsecret", 12) == 0);
                    static const uint8_t expect_tid[16] = {0x6f, 0x2f, 0x1c, 0x2e, 0x1d, 0x3b, 0x4a, 0x5c,
                                                           0x9e, 0x7f, 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f};
                    CHECK(cft_capr_data(&params_st, 1, &p, &plen) && plen == 16 && memcmp(p, expect_tid, 16) == 0);
                    e->reg_verified = true;

                    static const uint8_t cuuid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
                    e->ctrl_tx_len = edge_build_register_ret_ok(e->ctrl_tx, sizeof(e->ctrl_tx), cuuid, "sjc01");
                    e->ctrl_tx_off = 0;
                    CHECK(e->ctrl_tx_len > 0);
                    nghttp2_session_resume_data(h2, e->ctrl_stream);
                    nghttp2_submit_goaway(h2, NGHTTP2_FLAG_NONE, 0, NGHTTP2_NO_ERROR, NULL, 0);
                    e->reg_step = 2;
                }
                memmove(e->ctrl_rx, e->ctrl_rx + fn, e->ctrl_rx_len - (size_t)fn);
                e->ctrl_rx_len -= (size_t)fn;
            }
        }
        if (e->mode == M_THROTTLE) {
            usleep(8000); /* ~500 KB/s */
            if (e->body_end) break;
        }
    }
    nghttp2_session_del(h2);
    mbedtls_ssl_close_notify(&e->ssl);
out:
    mbedtls_ssl_free(&e->ssl);
    mbedtls_net_free(&net);
    mbedtls_ssl_config_free(&conf);
    mbedtls_pk_free(&pk);
    mbedtls_x509_crt_free(&crt);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&ent);
    return NULL;
}

/* ---- the library side ---- */
typedef struct {
    size_t pos, total; /* total == 0: endless */
} gen_t;

static int gen_read(void *ctx, uint8_t *buf, size_t len) {
    gen_t *g = ctx;
    size_t n = len;
    if (g->total) {
        if (g->pos >= g->total) return 0;
        if (g->total - g->pos < n) n = g->total - g->pos;
    }
    memset(buf, 'x', n);
    g->pos += n;
    return (int)n;
}
static void gen_cleanup(void *ctx) { free(ctx); }

static void handler(const cft_request_t *req, cft_response_t *res, void *user) {
    (void)user;
    gen_t *g = calloc(1, sizeof(*g));
    CHECK(g);
    g->total = strcmp(cft_req_path(req), "/fin") == 0 ? BODY_FIN : 0;
    CHECK(cft_res_stream(res, gen_read, g) == 0);
    cft_res_stream_cleanup(res, gen_cleanup);
}

typedef struct {
    int rc;
    uint32_t ms;
    uint8_t attempts;
    edge_t edge;
} result_t;

static void run_case(int mode, uint32_t register_ms, uint32_t send_ms, result_t *out) {
    memset(out, 0, sizeof(*out));
    edge_t *e = &out->edge;
    e->mode = mode;
    e->lfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(e->lfd >= 0);
    int one = 1, rcvbuf = 16384;
    setsockopt(e->lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    setsockopt(e->lfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof rcvbuf);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(bind(e->lfd, (struct sockaddr *)&a, sizeof a) == 0 && listen(e->lfd, 1) == 0);
    socklen_t al = sizeof a;
    CHECK(getsockname(e->lfd, (struct sockaddr *)&a, &al) == 0);

    const char *json = "{\"a\":\"abc123\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e5f\",\"s\":\"c2VjcmV0c2VjcmV0\"}";
    char tok[256];
    cft_b64_encode_raw((const uint8_t *)json, strlen(json), tok, sizeof(tok));
    cft_config_t cfg = {.token = tok,
                        .handler = handler,
                        .edge_host = "127.0.0.1",
                        .edge_port = ntohs(a.sin_port),
                        .register_timeout_ms = register_ms,
                        .send_timeout_ms = send_ms,
                        /* negative control: CFT_TEST_NO_BUDGET=1 disables the send budget and the throttle case must then fail */
                        .send_budget_bytes = getenv("CFT_TEST_NO_BUDGET") ? (1u << 30) : 0};
    cft_tunnel_t *t = cft_tunnel_new(&cfg);
    CHECK(t);
    mbedtls_x509_crt_free(&t->ca); /* trust the test certificate instead of the Cloudflare CA */
    mbedtls_x509_crt_init(&t->ca);
    CHECK(mbedtls_x509_crt_parse(&t->ca, (const uint8_t *)FAKE_EDGE_CERT_PEM, sizeof(FAKE_EDGE_CERT_PEM)) == 0);

    pthread_t th;
    CHECK(pthread_create(&th, NULL, edge_thread, e) == 0);
    uint32_t t0 = cft_now_ms();
    out->rc = cft_tunnel_run(t);
    out->ms = cft_now_ms() - t0;
    out->attempts = t->attempts;
    e->stop = 1;
    pthread_join(th, NULL);
    close(e->lfd);
    cft_tunnel_free(t);
}

static void test_multi_addr_fallback(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(lfd >= 0);
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(bind(lfd, (struct sockaddr *)&a, sizeof a) == 0 && listen(lfd, 1) == 0);
    socklen_t al = sizeof a;
    CHECK(getsockname(lfd, (struct sockaddr *)&a, &al) == 0);

    const char *json = "{\"a\":\"abc123\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e5f\",\"s\":\"c2VjcmV0c2VjcmV0\"}";
    char tok[256];
    cft_b64_encode_raw((const uint8_t *)json, strlen(json), tok, sizeof(tok));
    cft_config_t cfg = {.token = tok,
                        .handler = handler,
                        .edge_host = "multi.test",
                        .edge_port = ntohs(a.sin_port),
                        .handshake_timeout_ms = 600};
    cft_tunnel_t *t = cft_tunnel_new(&cfg);
    CHECK(t);

    g_blackhole_closed = 0;
    g_blackhole_fd = -1;
    uint32_t deadline = 0;
    uint32_t t0 = cft_now_ms();
    int rc = tcp_connect(t, &deadline);
    uint32_t elapsed = cft_now_ms() - t0;
    printf("multi_addr: rc=%d after %u ms, blackhole_closed=%d\n", rc, elapsed, g_blackhole_closed);
    CHECK(rc == 0);
    CHECK(g_blackhole_closed == 1);
    CHECK(g_blackhole_fd == -1);
    CHECK(t->net.fd >= 0);
    CHECK(elapsed >= 250 && elapsed < 550);

    int cfd = accept(lfd, NULL, NULL);
    if (cfd >= 0) close(cfd);
    close(t->net.fd);
    t->net.fd = -1;
    cft_tunnel_free(t);
    close(lfd);
}

static void test_retry_after_reset_on_run(void) {
    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(lfd >= 0);
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    CHECK(bind(lfd, (struct sockaddr *)&a, sizeof a) == 0);
    socklen_t al = sizeof a;
    CHECK(getsockname(lfd, (struct sockaddr *)&a, &al) == 0);
    uint16_t closed_port = ntohs(a.sin_port);
    close(lfd);

    const char *json = "{\"a\":\"abc123\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e5f\",\"s\":\"c2VjcmV0c2VjcmV0\"}";
    char tok[256];
    cft_b64_encode_raw((const uint8_t *)json, strlen(json), tok, sizeof(tok));
    cft_config_t cfg = {.token = tok,
                        .handler = handler,
                        .edge_host = "127.0.0.1",
                        .edge_port = closed_port,
                        .handshake_timeout_ms = 500};
    cft_tunnel_t *t = cft_tunnel_new(&cfg);
    CHECK(t);

    /* Simulate stale retry_after_ms and should_retry=false left over from a prior failed registration */
    t->retry_after_ms = 30000;
    t->should_retry = false;
    CHECK(cft_tunnel_retry_after_ms(t) == 30000);
    CHECK(cft_tunnel_should_retry(t) == false);

    int rc = cft_tunnel_run(t);
    CHECK(rc == CFT_ERR_CONNECT);
    CHECK(cft_tunnel_retry_after_ms(t) == 0);
    CHECK(cft_tunnel_should_retry(t) == true);

    /* Also verify latched stop between runs resets both fields on early return */
    t->retry_after_ms = 30000;
    t->should_retry = false;
    cft_tunnel_stop(t);
    rc = cft_tunnel_run(t);
    CHECK(rc == 0);
    CHECK(cft_tunnel_retry_after_ms(t) == 0);
    CHECK(cft_tunnel_should_retry(t) == true);
    cft_tunnel_free(t);
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    test_multi_addr_fallback();
    test_retry_after_reset_on_run();
    result_t r;

    run_case(M_SILENT, 1000, 0, &r);
    printf("silent:   rc=%d after %u ms, edge pings acked %d/%d\n", r.rc, r.ms, r.edge.pings_acked, r.edge.pings_sent);
    CHECK(r.rc == CFT_ERR_TIMEOUT);
    CHECK(r.ms >= 900 && r.ms < 4000); /* the edge kept the connection alive with PINGs, only the deadline ended it */
    CHECK(r.edge.pings_acked > 0);
    CHECK(r.attempts == 1);

    run_case(M_GOAWAY_ERR, 60000, 0, &r);
    printf("goaway_e: rc=%d after %u ms attempts=%u\n", r.rc, r.ms, r.attempts);
    CHECK(r.rc == CFT_ERR_CLOSED && r.attempts == 1);

    run_case(M_GOAWAY_NOERR, 60000, 0, &r);
    printf("goaway_0: rc=%d after %u ms attempts=%u\n", r.rc, r.ms, r.attempts);
    CHECK(r.rc == CFT_ERR_CLOSED && r.attempts == 1);

    run_case(M_STALL, 60000, 1000, &r);
    printf("stall:    rc=%d after %u ms, edge received %zu bytes\n", r.rc, r.ms, r.edge.body_got);
    CHECK(r.rc == CFT_ERR_TIMEOUT);
    CHECK(r.ms >= 900 && r.ms < 8000);
    CHECK(r.edge.body_got > 0);

    run_case(M_THROTTLE, 60000, 0, &r);
    printf("throttle: rc=%d after %u ms, edge received %zu bytes, pings %d/%d acked, max ack latency %u ms\n", r.rc, r.ms,
           r.edge.body_got, r.edge.pings_acked, r.edge.pings_sent, r.edge.max_ping_ms);
    CHECK(r.edge.body_end && r.edge.body_got == BODY_FIN);
    CHECK(r.edge.pings_sent >= 5 && r.edge.pings_acked >= r.edge.pings_sent - 3); /* the last ones may still be in flight when the body ends */
    CHECK(r.edge.max_ping_ms < 2500);

    run_case(M_TLS12_ONLY, 1000, 0, &r);
    printf("tls12:    rc=%d after %u ms\n", r.rc, r.ms);
    CHECK(r.rc == CFT_ERR_TLS);

    run_case(M_REGISTER, 5000, 0, &r);
    printf("register: rc=%d after %u ms, verified=%d\n", r.rc, r.ms, r.edge.reg_verified);
    CHECK(r.rc == CFT_ERR_CLOSED);
    CHECK(r.edge.reg_verified);

    puts("fake edge ok");
    return 0;
}
