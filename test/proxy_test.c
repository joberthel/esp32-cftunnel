/*
 * Standalone host tests for cft_proxy (local HTTP/1.1 proxy mode).
 *
 * Drives the real cftunnel.c nghttp2 callbacks against an in-memory nghttp2
 * client (no TLS, no Cloudflare edge) and proxies requests through
 * cft_proxy_handler() to a real local loopback TCP HTTP/1.1 test server.
 */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>

#include "../src/cftunnel.c"
#include "cft_proxy.h"
#include "check.h"

/* ----------------------------------------------------- in-memory h2 harness */

typedef struct {
    char name[128];
    char value[512];
} dec_hdr_t;

static buf_t wire_s2c;
static nghttp2_session *cli;
static int got_status[64];
static uint8_t got_body[64][16384];
static size_t got_body_len[64];
static dec_hdr_t got_hdrs[64][32];
static size_t got_nhdrs[64];
static bool closed_cli[64];
static uint32_t closed_err[64];

static nghttp2_ssize srv_send(nghttp2_session *h, const uint8_t *d, size_t l, int f, void *u) {
    (void)h;
    (void)f;
    (void)u;
    CHECK(buf_append(&wire_s2c, d, l));
    return (nghttp2_ssize)l;
}

static nghttp2_ssize cli_send(nghttp2_session *h, const uint8_t *d, size_t l, int f, void *u) {
    (void)h;
    (void)f;
    cft_tunnel_t *t = u;
    nghttp2_ssize rv = nghttp2_session_mem_recv2(t->h2, d, l);
    CHECK(rv == (nghttp2_ssize)l);
    return (nghttp2_ssize)l;
}

static void decode_cf_headers(int32_t sid, const uint8_t *v, size_t vl) {
    char *s = dup_n(v, vl);
    CHECK(s);
    char *p = s;
    while (*p && got_nhdrs[sid] < 32) {
        char *semi = strchr(p, ';');
        if (semi) *semi = '\0';
        char *colon = strchr(p, ':');
        if (colon) {
            *colon = '\0';
            dec_hdr_t *dh = &got_hdrs[sid][got_nhdrs[sid]];
            long nl = cft_b64_decode(p, strlen(p), (uint8_t *)dh->name, sizeof(dh->name) - 1);
            long vlen = cft_b64_decode(colon + 1, strlen(colon + 1), (uint8_t *)dh->value, sizeof(dh->value) - 1);
            if (nl >= 0 && vlen >= 0) {
                dh->name[nl] = '\0';
                dh->value[vlen] = '\0';
                got_nhdrs[sid]++;
            }
        }
        if (!semi) break;
        p = semi + 1;
    }
    free(s);
}

static const char *find_got_hdr(int32_t sid, const char *name) {
    for (size_t i = 0; i < got_nhdrs[sid]; i++) {
        if (strcasecmp(got_hdrs[sid][i].name, name) == 0) return got_hdrs[sid][i].value;
    }
    return NULL;
}

static int cli_hdr(nghttp2_session *h, const nghttp2_frame *fr, const uint8_t *n, size_t nl, const uint8_t *v, size_t vl,
                   uint8_t fl, void *u) {
    (void)h;
    (void)fl;
    (void)u;
    int32_t sid = fr->hd.stream_id;
    if (sid < 0 || sid >= 64) return 0;
    if (nl == 7 && memcmp(n, ":status", 7) == 0) {
        char tmp[16];
        size_t c = vl < sizeof(tmp) - 1 ? vl : sizeof(tmp) - 1;
        memcpy(tmp, v, c);
        tmp[c] = '\0';
        got_status[sid] = atoi(tmp);
    } else if (nl == 31 && memcmp(n, "cf-cloudflared-response-headers", 31) == 0) {
        decode_cf_headers(sid, v, vl);
    }
    return 0;
}

static int cli_data(nghttp2_session *h, uint8_t f, int32_t id, const uint8_t *d, size_t l, void *u) {
    (void)h;
    (void)f;
    (void)u;
    if (id >= 0 && id < 64) {
        CHECK(got_body_len[id] + l <= sizeof(got_body[id]));
        memcpy(got_body[id] + got_body_len[id], d, l);
        got_body_len[id] += l;
    }
    return 0;
}

static int cli_close(nghttp2_session *h, int32_t id, uint32_t e, void *u) {
    (void)h;
    (void)u;
    if (id >= 0 && id < 64) {
        closed_cli[id] = true;
        closed_err[id] = e;
    }
    return 0;
}

static void pump(cft_tunnel_t *t) {
    for (int i = 0; i < 32; i++) {
        nghttp2_session_send(cli);
        nghttp2_session_send(t->h2);
        if (wire_s2c.len) {
            nghttp2_session_mem_recv2(cli, wire_s2c.p, wire_s2c.len);
            wire_s2c.len = 0;
        } else {
            break;
        }
    }
}

static void wait_stream_done(cft_tunnel_t *t, int32_t id) {
    for (int i = 0; i < 500; i++) {
        poll_streams(t, true);
        pump(t);
        if (closed_cli[id]) return;
        usleep(10000);
    }
    CHECK(closed_cli[id]);
}

static cft_tunnel_t *mk(void *user) {
    cft_tunnel_t *t = calloc(1, sizeof(*t));
    CHECK(t);
    t->cfg.handler = cft_proxy_handler;
    t->cfg.user = user;
    t->cfg.max_request_body = 65536;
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
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb, cli_data);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb, cli_close);
    nghttp2_session_client_new(&cli, cb, t);
    nghttp2_session_callbacks_del(cb);
    nghttp2_submit_settings(cli, 0, NULL, 0);

    memset(got_status, 0, sizeof(got_status));
    memset(got_body_len, 0, sizeof(got_body_len));
    memset(got_nhdrs, 0, sizeof(got_nhdrs));
    memset(closed_cli, 0, sizeof(closed_cli));
    memset(closed_err, 0, sizeof(closed_err));
    return t;
}

static void teardown(cft_tunnel_t *t) {
    nghttp2_session_del(t->h2);
    t->h2 = NULL;
    while (t->streams) stream_free(t, t->streams);
    drain_gone(t);
    nghttp2_session_del(cli);
    cli = NULL;
    cft_tunnel_free(t);
}

typedef struct {
    const uint8_t *data;
    size_t len;
    size_t sent;
} mem_src_t;

static nghttp2_ssize mem_prov(nghttp2_session *s, int32_t sid, uint8_t *buf, size_t len, uint32_t *flags,
                              nghttp2_data_source *src, void *ud) {
    (void)s;
    (void)sid;
    (void)ud;
    mem_src_t *ms = src->ptr;
    size_t rem = ms->len - ms->sent;
    size_t n = rem < len ? rem : len;
    if (n > 0) memcpy(buf, ms->data + ms->sent, n);
    ms->sent += n;
    if (ms->sent == ms->len) *flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)n;
}

/* ----------------------------------------------------- loopback HTTP server */

typedef struct {
    int lfd;
    uint16_t port;
    _Atomic bool stop;
    pthread_mutex_t mu;
    char last_req[4096];
    size_t last_req_len;
    pthread_mutex_t hold_mu;
    pthread_cond_t hold_cv;
    bool hold_entered;
    bool hold_release;
    bool stall_entered;
    bool stall_release;
    bool stall_done;
} mock_server_t;

static bool write_all_fd(int fd, const void *buf, size_t len) {
    const uint8_t *p = buf;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, p + off, len - off);
        if (n <= 0) return false;
        off += (size_t)n;
    }
    return true;
}

static void get_last_req(mock_server_t *srv, char *buf, size_t sz) {
    pthread_mutex_lock(&srv->mu);
    size_t avail = srv->last_req_len < sizeof(srv->last_req) - 1 ? srv->last_req_len : sizeof(srv->last_req) - 1;
    size_t n = avail < sz - 1 ? avail : sz - 1;
    memcpy(buf, srv->last_req, n);
    buf[n] = '\0';
    pthread_mutex_unlock(&srv->mu);
}

static void handle_client(mock_server_t *srv, int cfd) {
    char buf[8192];
    size_t len = 0;
    size_t hdr_end = 0;
    while (len < sizeof(buf) - 1) {
        ssize_t n = read(cfd, buf + len, sizeof(buf) - 1 - len);
        if (n <= 0) {
            close(cfd);
            return;
        }
        len += (size_t)n;
        buf[len] = '\0';
        char *eoh = strstr(buf, "\r\n\r\n");
        if (eoh) {
            hdr_end = (size_t)(eoh - buf) + 4;
            break;
        }
    }
    if (!hdr_end) {
        close(cfd);
        return;
    }

    /* If Content-Length is present, read the full request body before replying. */
    size_t clen = 0;
    char *cl_hdr = strcasestr(buf, "\r\nContent-Length:");
    if (cl_hdr && (size_t)(cl_hdr - buf) < hdr_end) clen = (size_t)strtoul(cl_hdr + 17, NULL, 10);
    while (len < hdr_end + clen && len < sizeof(buf) - 1) {
        ssize_t n = read(cfd, buf + len, sizeof(buf) - 1 - len);
        if (n <= 0) break;
        len += (size_t)n;
    }

    pthread_mutex_lock(&srv->mu);
    size_t save = len < sizeof(srv->last_req) - 1 ? len : sizeof(srv->last_req) - 1;
    memcpy(srv->last_req, buf, save);
    srv->last_req[save] = '\0';
    srv->last_req_len = len;
    pthread_mutex_unlock(&srv->mu);

    if (strncmp(buf, "GET /hello?a=1&b=2 ", 19) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 13\r\n"
            "\r\n"
            "Hello, proxy!";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "POST /echo ", 11) == 0) {
        char hdr[128];
        int hn = snprintf(hdr, sizeof(hdr),
                          "HTTP/1.1 200 OK\r\n"
                          "Content-Type: application/octet-stream\r\n"
                          "Content-Length: %zu\r\n"
                          "\r\n",
                          clen);
        write_all_fd(cfd, hdr, (size_t)hn);
        write_all_fd(cfd, buf + hdr_end, clen);
    } else if (strncmp(buf, "GET /chunked ", 13) == 0) {
        const char *p1 =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "X-Mode: chunked\r\n"
            "\r\n"
            "5;ext=1\r\nHello\r\n";
        write_all_fd(cfd, p1, strlen(p1));
        usleep(40000); /* force CFT_AGAIN between chunks */
        const char *p2 = "6\r\n World\r\n0\r\nX-Trailer: ignore\r\n\r\n";
        write_all_fd(cfd, p2, strlen(p2));
    } else if (strncmp(buf, "GET /missing ", 13) == 0) {
        const char *resp =
            "HTTP/1.1 404 Not Found\r\n"
            "Connection: keep-alive\r\n"
            "Keep-Alive: timeout=5\r\n"
            "X-Custom: esp32-ok\r\n"
            "cf-int-leak: secret\r\n"
            "Content-Length: 9\r\n"
            "\r\n"
            "not found";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /eof ", 9) == 0) {
        const char *p1 = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nstreamed-";
        const char *p2 = "to-eof-12345";
        write_all_fd(cfd, p1, strlen(p1));
        usleep(30000);
        write_all_fd(cfd, p2, strlen(p2));
    } else if (strncmp(buf, "GET /stall ", 11) == 0) {
        pthread_mutex_lock(&srv->hold_mu);
        srv->stall_entered = true;
        pthread_cond_broadcast(&srv->hold_cv);
        while (!srv->stall_release && !srv->stop) {
            pthread_cond_wait(&srv->hold_cv, &srv->hold_mu);
        }
        pthread_mutex_unlock(&srv->hold_mu);
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        write_all_fd(cfd, resp, strlen(resp));
        close(cfd);
        pthread_mutex_lock(&srv->hold_mu);
        srv->stall_done = true;
        pthread_cond_broadcast(&srv->hold_cv);
        pthread_mutex_unlock(&srv->hold_mu);
        return;
    } else if (strncmp(buf, "HEAD /head ", 11) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/octet-stream\r\n"
            "Content-Length: 12345\r\n"
            "\r\n";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /dup-cl ", 12) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Content-Length: 5\r\n"
            "Content-Length: 10\r\n"
            "\r\n"
            "hello";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /bad-hdr ", 13) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Content-Length : 5\r\n"
            "\r\n"
            "hello";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /bad-hdr2 ", 14) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "X-Bad : 1\r\n"
            "Content-Length: 2\r\n"
            "\r\n"
            "ok";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /nul-hdr-start ", 19) == 0) {
        static const char resp[] =
            "HTTP/1.1 200 OK\r\n"
            "\0X-A: 1\r\n"
            "Content-Length: 5\r\n"
            "\r\n"
            "hello";
        write_all_fd(cfd, resp, sizeof(resp) - 1);
    } else if (strncmp(buf, "GET /nul-hdr-val ", 17) == 0) {
        static const char resp[] =
            "HTTP/1.1 200 OK\r\n"
            "X-A: foo\0bar\r\n"
            "Content-Length: 5\r\n"
            "\r\n"
            "hello";
        write_all_fd(cfd, resp, sizeof(resp) - 1);
    } else if (strncmp(buf, "GET /nul-hdr-name ", 18) == 0) {
        static const char resp[] =
            "HTTP/1.1 200 OK\r\n"
            "X-\0A: 1\r\n"
            "Content-Length: 5\r\n"
            "\r\n"
            "hello";
        write_all_fd(cfd, resp, sizeof(resp) - 1);
    } else if (strncmp(buf, "GET /nul-status ", 16) == 0) {
        static const char resp[] =
            "HTTP/1.1 200 OK\0\r\n"
            "Content-Length: 5\r\n"
            "\r\n"
            "hello";
        write_all_fd(cfd, resp, sizeof(resp) - 1);
    } else if (strncmp(buf, "GET /custom-hdrs ", 17) == 0) {
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /100-one ", 13) == 0) {
        const char *resp =
            "HTTP/1.1 100 Continue\r\n\r\n"
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /100-split ", 15) == 0) {
        const char *p1 = "HTTP/1.1 100 Continue\r\n\r\n";
        write_all_fd(cfd, p1, strlen(p1));
        usleep(20000);
        const char *p2 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        write_all_fd(cfd, p2, strlen(p2));
    } else if (strncmp(buf, "GET /103-hints ", 15) == 0) {
        const char *resp =
            "HTTP/1.1 103 Early Hints\r\n"
            "Link: </app.css>; rel=preload\r\n"
            "X-Early: yes\r\n"
            "\r\n"
            "HTTP/1.1 200 OK\r\n"
            "X-Final: yes\r\n"
            "Content-Length: 2\r\n"
            "\r\n"
            "ok";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /101-upgrade ", 17) == 0) {
        const char *resp =
            "HTTP/1.1 101 Switching Protocols\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            "\r\n";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /100-flood ", 15) == 0) {
        for (int i = 0; i < 9; i++) {
            const char *p1 = "HTTP/1.1 100 Continue\r\n\r\n";
            write_all_fd(cfd, p1, strlen(p1));
        }
        const char *p2 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        write_all_fd(cfd, p2, strlen(p2));
    } else if (strncmp(buf, "GET /te-gzip ", 13) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: gzip\r\n"
            "\r\n"
            "abc";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /te-gzip-chunked ", 21) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: gzip, chunked\r\n"
            "\r\n"
            "2\r\nok\r\n0\r\n\r\n";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /te-chunked-gzip ", 21) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked, gzip\r\n"
            "\r\n"
            "2\r\nok\r\n0\r\n\r\n";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /te-dup ", 12) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "2\r\nok\r\n0\r\n\r\n";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /te-chunked-ows ", 20) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding:  CHUNKED \t\r\n"
            "\r\n"
            "2\r\nok\r\n0\r\n\r\n";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /clen-too-long ", 19) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "X-Upstream: yes\r\n"
            "Content-Length: 1000000000000000\r\n"
            "\r\n"
            "ok";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /hdr-ctl-01 ", 16) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "X-Bad: a\x01" "b\r\n"
            "Content-Length: 2\r\n"
            "\r\n"
            "ok";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /hdr-ctl-7f ", 16) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "X-Bad: a\x7f" "b\r\n"
            "Content-Length: 2\r\n"
            "\r\n"
            "ok";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /conn-hop ", 14) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "X-Custom-Hop: secret-before\r\n"
            "Connection: X-Custom-Hop, Keep-Alive\r\n"
            "X-Keep-Me: preserved\r\n"
            "Keep-Alive: timeout=5\r\n"
            "Content-Length: 2\r\n"
            "\r\n"
            "ok";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /hold ", 10) == 0) {
        pthread_mutex_lock(&srv->hold_mu);
        srv->hold_entered = true;
        pthread_cond_broadcast(&srv->hold_cv);
        while (!srv->hold_release && !srv->stop) {
            pthread_cond_wait(&srv->hold_cv, &srv->hold_mu);
        }
        pthread_mutex_unlock(&srv->hold_mu);
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nheld";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /bad-chunk ", 15) == 0) {
        const char *resp =
            "HTTP/1.1 200 OK\r\n"
            "Transfer-Encoding: chunked\r\n"
            "\r\n"
            "ZZZZ\r\n";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /big-hdrs ", 14) == 0) {
        const char *status_line = "HTTP/1.1 200 OK\r\n";
        write_all_fd(cfd, status_line, strlen(status_line));
        char pad[128];
        memset(pad, 'a', sizeof(pad));
        for (int i = 0; i < 80; i++) {
            write_all_fd(cfd, "X-Pad: ", 7);
            write_all_fd(cfd, pad, sizeof(pad));
            write_all_fd(cfd, "\r\n", 2);
        }
        write_all_fd(cfd, "\r\n", 2);
    } else if (strncmp(buf, "GET /no-content ", 16) == 0) {
        const char *resp =
            "HTTP/1.1 204 No Content\r\n"
            "X-Test: empty204\r\n"
            "\r\n";
        write_all_fd(cfd, resp, strlen(resp));
    } else if (strncmp(buf, "GET /not-modified ", 18) == 0) {
        const char *resp =
            "HTTP/1.1 304 Not Modified\r\n"
            "ETag: \"v1\"\r\n"
            "\r\n";
        write_all_fd(cfd, resp, strlen(resp));
    }
    close(cfd);
}

static void *server_thread(void *arg) {
    mock_server_t *srv = arg;
    while (!srv->stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(srv->lfd, &rfds);
        struct timeval tv = {.tv_sec = 0, .tv_usec = 50000};
        int sr = select(srv->lfd + 1, &rfds, NULL, NULL, &tv);
        if (sr > 0) {
            int cfd = accept(srv->lfd, NULL, NULL);
            if (cfd >= 0) handle_client(srv, cfd);
        }
    }
    return NULL;
}

static int bind_ephemeral(uint16_t *port_out) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(fd >= 0);
    int one = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = htonl(INADDR_LOOPBACK),
        .sin_port = 0,
    };
    CHECK(bind(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0);
    socklen_t al = sizeof(addr);
    CHECK(getsockname(fd, (struct sockaddr *)&addr, &al) == 0);
    *port_out = ntohs(addr.sin_port);
    CHECK(listen(fd, 8) == 0);
    return fd;
}

static bool wait_flag_timed(pthread_mutex_t *mu, pthread_cond_t *cv, const bool *flag, int timeout_sec) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += timeout_sec;
    while (!*flag) {
        if (pthread_cond_timedwait(cv, mu, &ts) == ETIMEDOUT) break;
    }
    return *flag;
}

static bool wait_workers_idle(int timeout_ms) {
    for (int elapsed = 0; elapsed < timeout_ms; elapsed += 2) {
        if (cft_proxy_active_workers() == 0) return true;
        usleep(2000);
    }
    return cft_proxy_active_workers() == 0;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);
    mock_server_t srv = {0};
    CHECK(pthread_mutex_init(&srv.mu, NULL) == 0);
    CHECK(pthread_mutex_init(&srv.hold_mu, NULL) == 0);
    CHECK(pthread_cond_init(&srv.hold_cv, NULL) == 0);
    srv.lfd = bind_ephemeral(&srv.port);

    pthread_t sth;
    CHECK(pthread_create(&sth, NULL, server_thread, &srv) == 0);

    cft_proxy_config_t pcfg = {
        .host = NULL, /* defaults to 127.0.0.1 */
        .port = srv.port,
        .timeout_ms = 5000,
    };

    /* 1. GET with Content-Length, query string, and header filtering */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/hello?a=1&b=2"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
            NV("accept", "text/plain"),
            NV("user-agent", "cft-test/1.0"),
            NV("cf-cloudflared-secret", "drop-me"),
            NV("cf-int-token", "drop-me-too"),
            NV("cf-proxy-meta", "drop-me-three"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);

        CHECK(got_status[id] == 200);
        CHECK(got_body_len[id] == 13);
        CHECK(memcmp(got_body[id], "Hello, proxy!", 13) == 0);
        const char *ct = find_got_hdr(id, "content-type");
        CHECK(ct && strcmp(ct, "text/plain") == 0);
        const char *cl = find_got_hdr(id, "content-length");
        CHECK(cl && strcmp(cl, "13") == 0);

        char last_req[4096];
        get_last_req(&srv, last_req, sizeof(last_req));
        CHECK(strstr(last_req, "Host: example.com\r\n") != NULL);
        CHECK(strstr(last_req, "Connection: close\r\n") != NULL);
        CHECK(strcasestr(last_req, "accept: text/plain\r\n") != NULL);
        CHECK(strcasestr(last_req, "user-agent: cft-test/1.0\r\n") != NULL);
        CHECK(strcasestr(last_req, "keep-alive") == NULL);
        CHECK(strcasestr(last_req, "cf-cloudflared-") == NULL);
        CHECK(strcasestr(last_req, "cf-int-") == NULL);
        CHECK(strcasestr(last_req, "cf-proxy-") == NULL);
        teardown(t);
    }

    /* 2. POST echo with binary/text body */
    {
        cft_tunnel_t *t = mk(&pcfg);
        uint8_t payload[4096];
        for (size_t i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)((i * 31 + 7) & 0xff);
        mem_src_t ms = {.data = payload, .len = sizeof(payload)};
        nghttp2_data_provider2 dp = {.source.ptr = &ms, .read_callback = mem_prov};
        nghttp2_nv nv[] = {
            NV(":method", "POST"),
            NV(":path", "/echo"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
            NV("content-type", "application/octet-stream"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), &dp, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);

        CHECK(got_status[id] == 200);
        CHECK(got_body_len[id] == sizeof(payload));
        CHECK(memcmp(got_body[id], payload, sizeof(payload)) == 0);
        teardown(t);
    }

    /* 3. Transfer-Encoding: chunked response with chunk split + CFT_AGAIN */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/chunked"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);

        CHECK(got_status[id] == 200);
        CHECK(got_body_len[id] == 11);
        CHECK(memcmp(got_body[id], "Hello World", 11) == 0);
        const char *xm = find_got_hdr(id, "x-mode");
        CHECK(xm && strcmp(xm, "chunked") == 0);
        CHECK(find_got_hdr(id, "transfer-encoding") == NULL);
        teardown(t);
    }

    /* 4. 404 status + custom header + hop-by-hop/cf-int stripping */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/missing"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);

        CHECK(got_status[id] == 404);
        CHECK(got_body_len[id] == 9);
        CHECK(memcmp(got_body[id], "not found", 9) == 0);
        const char *xc = find_got_hdr(id, "x-custom");
        CHECK(xc && strcmp(xc, "esp32-ok") == 0);
        CHECK(find_got_hdr(id, "connection") == NULL);
        CHECK(find_got_hdr(id, "keep-alive") == NULL);
        CHECK(find_got_hdr(id, "cf-int-leak") == NULL);
        teardown(t);
    }

    /* 5. Unreachable port -> 502 Bad Gateway */
    {
        uint16_t dead_port = 0;
        int dead_fd = bind_ephemeral(&dead_port);
        close(dead_fd);

        cft_proxy_config_t dead_cfg = {.host = "127.0.0.1", .port = dead_port, .timeout_ms = 1000};
        cft_tunnel_t *t = mk(&dead_cfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);

        CHECK(got_status[id] == 502);
        teardown(t);
    }

    /* 6. Read-until-EOF response (no Content-Length, no chunked) */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/eof"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);

        CHECK(got_status[id] == 200);
        CHECK(got_body_len[id] == 21);
        CHECK(memcmp(got_body[id], "streamed-to-eof-12345", 21) == 0);
        teardown(t);
    }

    /* 7. Visitor cancels stream before upstream answers -> CFT_ERR_GONE, clean teardown */
    {
        cft_tunnel_t *t = mk(&pcfg);
        pthread_mutex_lock(&srv.hold_mu);
        srv.stall_entered = false;
        srv.stall_release = false;
        srv.stall_done = false;
        pthread_mutex_unlock(&srv.hold_mu);

        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/stall"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);

        /* Wait until upstream receives /stall so the worker is blocked awaiting headers */
        pthread_mutex_lock(&srv.hold_mu);
        bool entered = wait_flag_timed(&srv.hold_mu, &srv.hold_cv, &srv.stall_entered, 5);
        pthread_mutex_unlock(&srv.hold_mu);
        CHECK(entered);

        nghttp2_submit_rst_stream(cli, 0, id, NGHTTP2_CANCEL);
        pump(t);
        CHECK(!t->streams);
        teardown(t);

        /* Release /stall and wait for the server handler to exit cleanly */
        pthread_mutex_lock(&srv.hold_mu);
        srv.stall_release = true;
        pthread_cond_broadcast(&srv.hold_cv);
        bool done = wait_flag_timed(&srv.hold_mu, &srv.hold_cv, &srv.stall_done, 5);
        pthread_mutex_unlock(&srv.hold_mu);
        CHECK(done);
        CHECK(wait_workers_idle(5000));
    }

    /* 8. Custom visitor request header forwarding + hop-by-hop / cf-int-* stripping */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/custom-hdrs"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
            NV("host", "spoofed.example"),
            NV("content-length", "0"),
            NV("x-custom-auth", "secret-42"),
            NV("x-trace-id", "abc-123"),
            NV("te", "trailers"),
            NV("trailer", "x-checksum"),
            NV("proxy-authorization", "Basic xxx"),
            NV("proxy-foo", "bar"),
            NV("cf-int-secret", "drop-me"),
            NV("cf-cloudflared-internal", "drop-me"),
            NV("cf-proxy-extra", "drop-me"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);

        CHECK(got_status[id] == 200);
        CHECK(got_body_len[id] == 2);
        CHECK(memcmp(got_body[id], "ok", 2) == 0);
        char last_req[4096];
        get_last_req(&srv, last_req, sizeof(last_req));
        CHECK(strcasestr(last_req, "x-custom-auth: secret-42\r\n") != NULL);
        CHECK(strcasestr(last_req, "x-trace-id: abc-123\r\n") != NULL);
        CHECK(strstr(last_req, "Host: example.com\r\n") != NULL);
        CHECK(strcasestr(last_req, "spoofed.example") == NULL);
        CHECK(strcasestr(last_req, "content-length:") == NULL);
        CHECK(strstr(last_req, "Connection: close\r\n") != NULL);
        CHECK(strcasestr(last_req, "\r\nte:") == NULL);
        CHECK(strcasestr(last_req, "\r\ntrailer:") == NULL);
        CHECK(strcasestr(last_req, "proxy-") == NULL);
        CHECK(strcasestr(last_req, "cf-int-") == NULL);
        CHECK(strcasestr(last_req, "cf-cloudflared-") == NULL);
        CHECK(strcasestr(last_req, "cf-proxy-") == NULL);
        teardown(t);
    }

    /* 9. max_concurrent limit: excess request gets immediate 503, slot released after completion */
    {
        cft_proxy_config_t lim_cfg = {
            .host = "127.0.0.1",
            .port = srv.port,
            .timeout_ms = 5000,
            .max_concurrent = 1,
        };
        cft_tunnel_t *t = mk(&lim_cfg);

        pthread_mutex_lock(&srv.hold_mu);
        srv.hold_entered = false;
        srv.hold_release = false;
        pthread_mutex_unlock(&srv.hold_mu);

        nghttp2_nv nv1[] = {
            NV(":method", "GET"),
            NV(":path", "/hold"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id1 = nghttp2_submit_request2(cli, NULL, nv1, sizeof(nv1) / sizeof(nv1[0]), NULL, NULL);
        CHECK(id1 > 0);
        pump(t);

        /* Wait until upstream receives /hold so the worker slot is definitely occupied */
        pthread_mutex_lock(&srv.hold_mu);
        bool held = wait_flag_timed(&srv.hold_mu, &srv.hold_cv, &srv.hold_entered, 5);
        pthread_mutex_unlock(&srv.hold_mu);
        CHECK(held);

        /* Excess concurrent request immediately receives 503 without deferring */
        nghttp2_nv nv2[] = {
            NV(":method", "GET"),
            NV(":path", "/hello?a=1&b=2"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id2 = nghttp2_submit_request2(cli, NULL, nv2, sizeof(nv2) / sizeof(nv2[0]), NULL, NULL);
        CHECK(id2 > 0);
        pump(t);
        CHECK(closed_cli[id2]);
        CHECK(got_status[id2] == 503);
        CHECK(got_body_len[id2] == strlen("Service Unavailable\n"));
        CHECK(memcmp(got_body[id2], "Service Unavailable\n", got_body_len[id2]) == 0);
        const char *ct2 = find_got_hdr(id2, "content-type");
        CHECK(ct2 && strcmp(ct2, "text/plain") == 0);
        CHECK(!closed_cli[id1]);

        /* Release held request and verify it completes with 200 */
        pthread_mutex_lock(&srv.hold_mu);
        srv.hold_release = true;
        pthread_cond_broadcast(&srv.hold_cv);
        pthread_mutex_unlock(&srv.hold_mu);

        wait_stream_done(t, id1);
        CHECK(got_status[id1] == 200);
        CHECK(got_body_len[id1] == 4);
        CHECK(memcmp(got_body[id1], "held", 4) == 0);

        /* Subsequent request succeeds, confirming the slot was released */
        nghttp2_nv nv3[] = {
            NV(":method", "GET"),
            NV(":path", "/hello?a=1&b=2"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id3 = nghttp2_submit_request2(cli, NULL, nv3, sizeof(nv3) / sizeof(nv3[0]), NULL, NULL);
        CHECK(id3 > 0);
        pump(t);
        wait_stream_done(t, id3);
        CHECK(got_status[id3] == 200);
        CHECK(got_body_len[id3] == 13);
        CHECK(memcmp(got_body[id3], "Hello, proxy!", 13) == 0);

        teardown(t);
        CHECK(wait_workers_idle(5000));
    }

    /* 10. HEAD request preserves upstream Content-Length with 0-byte body (F4) */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv[] = {
            NV(":method", "HEAD"),
            NV(":path", "/head"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);

        CHECK(got_status[id] == 200);
        CHECK(got_body_len[id] == 0);
        const char *cl = find_got_hdr(id, "content-length");
        CHECK(cl && strcmp(cl, "12345") == 0);
        const char *ct = find_got_hdr(id, "content-type");
        CHECK(ct && strcmp(ct, "application/octet-stream") == 0);
        teardown(t);
    }

    /* 11. Invalid request method, path, and host return 400 Bad Request (F7) */
    {
        struct {
            char *method;
            char *path;
            char *authority;
        } bad_cases[] = {
            {"GET\tX", "/ok", "example.com"},
            {"GET X", "/ok", "example.com"},
            {"GET", "relative/path", "example.com"},
            {"GET", "/bad\tpath", "example.com"},
            {"GET", "/ok", "bad host"},
            {"GET", "/ok", "bad\x01host"},
        };
        for (size_t i = 0; i < sizeof(bad_cases) / sizeof(bad_cases[0]); i++) {
            cft_request_t req = {
                .method = bad_cases[i].method,
                .path = bad_cases[i].path,
                .authority = bad_cases[i].authority,
            };
            cft_response_t res = {.clen = -1};
            cft_proxy_handler(&req, &res, &pcfg);
            CHECK(res.status == 400);
            res_free(&res);
        }
    }

    /* 12. Upstream conflicting duplicate Content-Length -> 502 Bad Gateway (F7) */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/dup-cl"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);

        CHECK(got_status[id] == 502);
        teardown(t);
    }

    /* 13. Upstream response header with whitespace before ':' -> 502 Bad Gateway (F7) */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv1[] = {
            NV(":method", "GET"),
            NV(":path", "/bad-hdr"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id1 = nghttp2_submit_request2(cli, NULL, nv1, sizeof(nv1) / sizeof(nv1[0]), NULL, NULL);
        CHECK(id1 > 0);
        pump(t);
        wait_stream_done(t, id1);
        CHECK(got_status[id1] == 502);

        nghttp2_nv nv2[] = {
            NV(":method", "GET"),
            NV(":path", "/bad-hdr2"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id2 = nghttp2_submit_request2(cli, NULL, nv2, sizeof(nv2) / sizeof(nv2[0]), NULL, NULL);
        CHECK(id2 > 0);
        pump(t);
        wait_stream_done(t, id2);
        CHECK(got_status[id2] == 502);
        teardown(t);
    }

    /* 14. Embedded NUL bytes in upstream response status/headers -> 502 Bad Gateway (F-07) */
    {
        static const char *const paths[] = {
            "/nul-hdr-start",
            "/nul-hdr-val",
            "/nul-hdr-name",
            "/nul-status",
        };
        cft_tunnel_t *t = mk(&pcfg);
        for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
            nghttp2_nv nv[] = {
                NV(":method", "GET"),
                NV(":path", (char *)paths[i]),
                NV(":scheme", "https"),
                NV(":authority", "example.com"),
            };
            int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
            CHECK(id > 0);
            pump(t);
            wait_stream_done(t, id);
            CHECK(got_status[id] == 502);
        }
        teardown(t);
    }

    /* 15. Expect: 100-continue stripped before reaching upstream (F-08) */
    {
        cft_tunnel_t *t = mk(&pcfg);
        static const uint8_t payload[] = "ping";
        mem_src_t ms = {.data = payload, .len = sizeof(payload) - 1, .sent = 0};
        nghttp2_data_provider2 dp = {.source = {.ptr = &ms}, .read_callback = mem_prov};
        nghttp2_nv nv[] = {
            NV(":method", "POST"),
            NV(":path", "/echo"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
            NV("expect", "100-continue"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), &dp, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);

        CHECK(got_status[id] == 200);
        CHECK(got_body_len[id] == 4);
        CHECK(memcmp(got_body[id], "ping", 4) == 0);
        char last_req[4096];
        get_last_req(&srv, last_req, sizeof(last_req));
        CHECK(strcasestr(last_req, "Expect:") == NULL);
        teardown(t);
    }

    /* 16. 1xx interim responses (100 single/split, 103 Early Hints, 101 rejected, 1xx flood) (F-08) */
    {
        cft_tunnel_t *t = mk(&pcfg);
        static const char *const ok_paths[] = {"/100-one", "/100-split"};
        for (size_t i = 0; i < sizeof(ok_paths) / sizeof(ok_paths[0]); i++) {
            nghttp2_nv nv[] = {
                NV(":method", "GET"),
                NV(":path", (char *)ok_paths[i]),
                NV(":scheme", "https"),
                NV(":authority", "example.com"),
            };
            int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
            CHECK(id > 0);
            pump(t);
            wait_stream_done(t, id);
            CHECK(got_status[id] == 200);
            CHECK(got_body_len[id] == 2);
            CHECK(memcmp(got_body[id], "ok", 2) == 0);
        }

        nghttp2_nv nv103[] = {
            NV(":method", "GET"),
            NV(":path", "/103-hints"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id103 = nghttp2_submit_request2(cli, NULL, nv103, sizeof(nv103) / sizeof(nv103[0]), NULL, NULL);
        CHECK(id103 > 0);
        pump(t);
        wait_stream_done(t, id103);
        CHECK(got_status[id103] == 200);
        CHECK(got_body_len[id103] == 2);
        CHECK(memcmp(got_body[id103], "ok", 2) == 0);
        CHECK(find_got_hdr(id103, "X-Final") && strcmp(find_got_hdr(id103, "X-Final"), "yes") == 0);
        CHECK(find_got_hdr(id103, "Link") == NULL);
        CHECK(find_got_hdr(id103, "X-Early") == NULL);

        nghttp2_nv nv101[] = {
            NV(":method", "GET"),
            NV(":path", "/101-upgrade"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id101 = nghttp2_submit_request2(cli, NULL, nv101, sizeof(nv101) / sizeof(nv101[0]), NULL, NULL);
        CHECK(id101 > 0);
        pump(t);
        wait_stream_done(t, id101);
        CHECK(got_status[id101] == 502);

        nghttp2_nv nv_flood[] = {
            NV(":method", "GET"),
            NV(":path", "/100-flood"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id_flood = nghttp2_submit_request2(cli, NULL, nv_flood, sizeof(nv_flood) / sizeof(nv_flood[0]), NULL, NULL);
        CHECK(id_flood > 0);
        pump(t);
        wait_stream_done(t, id_flood);
        CHECK(got_status[id_flood] == 502);

        teardown(t);
    }

    /* 17. Transfer-Encoding strict validation (F-09) */
    {
        cft_tunnel_t *t = mk(&pcfg);
        const char *bad_paths[] = {"/te-gzip", "/te-gzip-chunked", "/te-chunked-gzip", "/te-dup"};
        for (size_t i = 0; i < sizeof(bad_paths) / sizeof(bad_paths[0]); i++) {
            nghttp2_nv nv[] = {
                NV(":method", "GET"),
                NV(":path", bad_paths[i]),
                NV(":scheme", "https"),
                NV(":authority", "example.com"),
            };
            int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
            CHECK(id > 0);
            pump(t);
            wait_stream_done(t, id);
            CHECK(got_status[id] == 502);
        }

        nghttp2_nv nv_ok[] = {
            NV(":method", "GET"),
            NV(":path", "/te-chunked-ows"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id_ok = nghttp2_submit_request2(cli, NULL, nv_ok, sizeof(nv_ok) / sizeof(nv_ok[0]), NULL, NULL);
        CHECK(id_ok > 0);
        pump(t);
        wait_stream_done(t, id_ok);
        CHECK(got_status[id_ok] == 200);
        CHECK(got_body_len[id_ok] == 2);
        CHECK(memcmp(got_body[id_ok], "ok", 2) == 0);
        CHECK(find_got_hdr(id_ok, "transfer-encoding") == NULL);

        teardown(t);
    }

    /* 18. Fail closed when cft_res_header() rejects a response header (F-10) */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/clen-too-long"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);
        CHECK(got_status[id] == 502);
        CHECK(find_got_hdr(id, "x-upstream") == NULL);
        CHECK(got_body_len[id] == strlen("upstream header error\n"));
        CHECK(memcmp(got_body[id], "upstream header error\n", got_body_len[id]) == 0);
        teardown(t);
    }

    /* 19. Reject upstream response headers with ASCII control characters (F-18) */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv1[] = {
            NV(":method", "GET"),
            NV(":path", "/hdr-ctl-01"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id1 = nghttp2_submit_request2(cli, NULL, nv1, sizeof(nv1) / sizeof(nv1[0]), NULL, NULL);
        CHECK(id1 > 0);
        pump(t);
        wait_stream_done(t, id1);
        CHECK(got_status[id1] == 502);

        nghttp2_nv nv2[] = {
            NV(":method", "GET"),
            NV(":path", "/hdr-ctl-7f"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id2 = nghttp2_submit_request2(cli, NULL, nv2, sizeof(nv2) / sizeof(nv2[0]), NULL, NULL);
        CHECK(id2 > 0);
        pump(t);
        wait_stream_done(t, id2);
        CHECK(got_status[id2] == 502);
        teardown(t);
    }

    /* 20. Strip hop-by-hop headers named in Connection: from upstream response (F-24) */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/conn-hop"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);
        CHECK(got_status[id] == 200);
        CHECK(got_body_len[id] == 2);
        CHECK(memcmp(got_body[id], "ok", 2) == 0);
        CHECK(find_got_hdr(id, "x-custom-hop") == NULL);
        CHECK(find_got_hdr(id, "keep-alive") == NULL);
        CHECK(find_got_hdr(id, "connection") == NULL);
        CHECK(find_got_hdr(id, "x-keep-me") && strcmp(find_got_hdr(id, "x-keep-me"), "preserved") == 0);
        teardown(t);
    }

    /* 21. Host header fallback when incoming Host / :authority is NULL or empty (F-24) */
    {
        char expected_host[64];

        /* NULL :authority and no Host header with default host (127.0.0.1) and non-80 port */
        cft_tunnel_t *t = mk(&pcfg);
        cft_request_t req1 = {.method = "GET", .path = "/custom-hdrs", .authority = NULL};
        cft_response_t res1 = {.status = 200, .clen = -1, .tun = t, .deferrable = true};
        cft_proxy_handler(&req1, &res1, &pcfg);
        CHECK(res1.defer != NULL);
        CHECK(wait_workers_idle(5000));
        CHECK(res1.defer->ready);
        CHECK(res1.defer->res.status == 200);
        char last_req[4096];
        get_last_req(&srv, last_req, sizeof(last_req));
        snprintf(expected_host, sizeof(expected_host), "\r\nHost: 127.0.0.1:%u\r\n", (unsigned)srv.port);
        CHECK(strstr(last_req, expected_host) != NULL);
        defer_unref(res1.defer, true);
        teardown(t);

        /* Empty :authority and no Host header with explicit cfg.host and non-80 port */
        cft_proxy_config_t named_cfg = pcfg;
        named_cfg.host = "localhost";
        t = mk(&named_cfg);
        cft_request_t req2 = {.method = "GET", .path = "/custom-hdrs", .authority = ""};
        cft_response_t res2 = {.status = 200, .clen = -1, .tun = t, .deferrable = true};
        cft_proxy_handler(&req2, &res2, &named_cfg);
        CHECK(res2.defer != NULL);
        CHECK(wait_workers_idle(5000));
        CHECK(res2.defer->ready);
        CHECK(res2.defer->res.status == 200);
        get_last_req(&srv, last_req, sizeof(last_req));
        snprintf(expected_host, sizeof(expected_host), "\r\nHost: localhost:%u\r\n", (unsigned)srv.port);
        CHECK(strstr(last_req, expected_host) != NULL);
        defer_unref(res2.defer, true);
        teardown(t);
    }

    /* 22. Upstream timeout (timeout_ms) -> 502 */
    {
        pthread_mutex_lock(&srv.hold_mu);
        srv.hold_entered = false;
        srv.hold_release = false;
        pthread_mutex_unlock(&srv.hold_mu);

        cft_proxy_config_t tcfg = pcfg;
        tcfg.timeout_ms = 150;
        cft_tunnel_t *t = mk(&tcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/hold"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);
        CHECK(got_status[id] == 502);

        pthread_mutex_lock(&srv.hold_mu);
        srv.hold_release = true;
        pthread_cond_broadcast(&srv.hold_cv);
        pthread_mutex_unlock(&srv.hold_mu);
        teardown(t);
    }

    /* 23. Malformed chunked encoding -> stream reset */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/bad-chunk"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);
        CHECK(got_status[id] == 200);
        CHECK(closed_cli[id] && closed_err[id] == NGHTTP2_INTERNAL_ERROR);
        teardown(t);
    }

    /* 24. Upstream headers >8192B -> 502 */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/big-hdrs"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);
        CHECK(got_status[id] == 502);
        teardown(t);
    }

    /* 25. 204 and 304 empty-body responses */
    {
        cft_tunnel_t *t = mk(&pcfg);
        nghttp2_nv nv1[] = {
            NV(":method", "GET"),
            NV(":path", "/no-content"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id1 = nghttp2_submit_request2(cli, NULL, nv1, sizeof(nv1) / sizeof(nv1[0]), NULL, NULL);
        CHECK(id1 > 0);
        pump(t);
        wait_stream_done(t, id1);
        CHECK(got_status[id1] == 204);
        CHECK(got_body_len[id1] == 0);
        CHECK(closed_err[id1] == 0);
        const char *xt = find_got_hdr(id1, "x-test");
        CHECK(xt && strcmp(xt, "empty204") == 0);

        nghttp2_nv nv2[] = {
            NV(":method", "GET"),
            NV(":path", "/not-modified"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id2 = nghttp2_submit_request2(cli, NULL, nv2, sizeof(nv2) / sizeof(nv2[0]), NULL, NULL);
        CHECK(id2 > 0);
        pump(t);
        wait_stream_done(t, id2);
        CHECK(got_status[id2] == 304);
        CHECK(got_body_len[id2] == 0);
        CHECK(closed_err[id2] == 0);
        const char *et = find_got_hdr(id2, "etag");
        CHECK(et && strcmp(et, "\"v1\"") == 0);
        teardown(t);
    }

    /* 26. cfg == NULL and cfg->port == 0 -> 502 */
    {
        cft_request_t req = {.method = "GET", .path = "/", .authority = "example.com"};
        cft_response_t res = {.status = 200, .clen = -1};
        cft_proxy_handler(&req, &res, NULL);
        CHECK(res.status == 502);
        free(res.body.p);

        cft_proxy_config_t zcfg = {.host = "127.0.0.1", .port = 0};
        cft_tunnel_t *t = mk(&zcfg);
        nghttp2_nv nv[] = {
            NV(":method", "GET"),
            NV(":path", "/"),
            NV(":scheme", "https"),
            NV(":authority", "example.com"),
        };
        int32_t id = nghttp2_submit_request2(cli, NULL, nv, sizeof(nv) / sizeof(nv[0]), NULL, NULL);
        CHECK(id > 0);
        pump(t);
        wait_stream_done(t, id);
        CHECK(got_status[id] == 502);
        teardown(t);
    }

    CHECK(wait_workers_idle(5000));

    pthread_mutex_lock(&srv.hold_mu);
    srv.stop = true;
    pthread_cond_broadcast(&srv.hold_cv);
    pthread_mutex_unlock(&srv.hold_mu);
    pthread_join(sth, NULL);
    pthread_cond_destroy(&srv.hold_cv);
    pthread_mutex_destroy(&srv.hold_mu);
    pthread_mutex_destroy(&srv.mu);
    close(srv.lfd);
    buf_free(&wire_s2c);
    puts("proxy_test ok");
    return 0;
}
