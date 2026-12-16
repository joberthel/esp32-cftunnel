/*
 * Host example: serve a small page through a Cloudflare Tunnel.
 *
 *   CF_TUNNEL_TOKEN=<token> ./cft_hello
 */
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "cftunnel.h"

static cft_tunnel_t *g_tunnel;
static volatile sig_atomic_t g_quit;
static unsigned g_hits;
static atomic_int g_slow_active;
#define SLOW_MAX_CONCURRENT 4

static void on_signal(int sig) {
    (void)sig;
    g_quit = 1;
    if (g_tunnel) cft_tunnel_stop(g_tunnel);
}

/* /big: 256 KB generated on the fly (pull model, never held in RAM as a whole). */
typedef struct {
    size_t pos, total;
} gen_t;

static int gen_read(void *ctx, uint8_t *buf, size_t len) {
    gen_t *g = ctx;
    size_t n = g->total - g->pos < len ? g->total - g->pos : len;
    for (size_t i = 0; i < n; i++) buf[i] = (uint8_t)('a' + (g->pos + i) % 26); /* content depends on the offset only */
    g->pos += n;
    return (int)n; /* 0 = end */
}

static void gen_cleanup(void *ctx) { free(ctx); }

/* /slow: answered 20 s later from another thread; the tunnel keeps serving meanwhile. */
static void *slow_worker(void *arg) {
    cft_deferred_t *d = arg;
    sleep(20);
    cft_response_t *r = cft_deferred_response(d);
    cft_res_header(r, "Content-Type", "text/plain");
    cft_res_print(r, "slow answer after 20 s\n");
    int rc = cft_deferred_complete(d);
    if (rc != 0) fprintf(stderr, "slow: visitor gone (%d)\n", rc);
    atomic_fetch_sub(&g_slow_active, 1);
    return NULL;
}

static void html_escape(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    size_t o = 0;
    for (const char *p = src ? src : ""; *p && o + 1 < dst_sz; p++) {
        const char *rep = NULL;
        switch (*p) {
        case '&': rep = "&amp;"; break;
        case '<': rep = "&lt;"; break;
        case '>': rep = "&gt;"; break;
        case '"': rep = "&quot;"; break;
        case '\'': rep = "&#39;"; break;
        default: break;
        }
        if (rep) {
            size_t rl = strlen(rep);
            if (o + rl >= dst_sz) break;
            memcpy(dst + o, rep, rl);
            o += rl;
        } else {
            dst[o++] = *p;
        }
    }
    dst[o] = '\0';
}

static void handler(const cft_request_t *req, cft_response_t *res, void *user) {
    (void)user;
    const char *path = cft_req_path(req);
    char buf[1024];

    if (strcmp(path, "/api/echo") == 0) {
        size_t len;
        const uint8_t *body = cft_req_body(req, &len);
        cft_res_header(res, "Content-Type", "application/octet-stream");
        cft_res_write(res, body, len);
        return;
    }
    if (strcmp(path, "/hdr") == 0) { /* header rules: bad headers are refused, Content-Length is sent once */
        int r1 = cft_res_header(res, "X-Evil", "a\r\nSet-Cookie: x=1");
        int r2 = cft_res_header(res, "cf-cloudflared-foo", "1");
        int r3 = cft_res_header(res, "Content-Length", "999"); /* wrong: the body length wins */
        cft_res_header(res, "X-Ok", "yes");
        snprintf(buf, sizeof(buf), "crlf=%d control=%d clen=%d\n", r1, r2, r3);
        cft_res_print(res, buf);
        return;
    }
    if (strcmp(path, "/nocontent") == 0) {
        cft_res_status(res, 204);
        cft_res_print(res, "dropped");
        return;
    }
    if (strcmp(path, "/big") == 0 || strcmp(path, "/big4m") == 0) { /* /big4m: 4 MiB, to exercise slow uplinks */
        gen_t *g = calloc(1, sizeof(*g));
        if (!g) {
            cft_res_status(res, 500);
            return;
        }
        g->total = path[4] == '4' ? 4 * 1024 * 1024 : 256 * 1024;
        snprintf(buf, sizeof(buf), "%zu", g->total);
        cft_res_header(res, "Content-Type", "text/plain");
        cft_res_header(res, "Content-Length", buf);
        if (cft_res_stream(res, gen_read, g) != 0) {
            free(g);
            cft_res_status(res, 500);
            return;
        }
        cft_res_stream_cleanup(res, gen_cleanup);
        return;
    }
    if (strcmp(path, "/slow") == 0) {
        if (atomic_fetch_add(&g_slow_active, 1) >= SLOW_MAX_CONCURRENT) {
            atomic_fetch_sub(&g_slow_active, 1);
            cft_res_status(res, 503);
            return;
        }
        cft_deferred_t *d = cft_res_defer(res);
        pthread_t th;
        if (!d || pthread_create(&th, NULL, slow_worker, d) != 0) {
            atomic_fetch_sub(&g_slow_active, 1);
            if (d) cft_deferred_complete(d); /* nothing filled in: 200 with an empty body */
            else cft_res_status(res, 503);
            return;
        }
        pthread_detach(th);
        return;
    }
    if (strcmp(path, "/") != 0) {
        cft_res_status(res, 404);
        cft_res_header(res, "Content-Type", "text/plain; charset=utf-8");
        cft_res_print(res, "not found\n");
        return;
    }

    const char *ua = cft_req_header(req, "user-agent");
    const char *ip = cft_req_header(req, "cf-connecting-ip");
    char host_esc[256], ip_esc[128], ua_esc[256];
    html_escape(host_esc, sizeof(host_esc), cft_req_host(req));
    html_escape(ip_esc, sizeof(ip_esc), ip ? ip : "?");
    html_escape(ua_esc, sizeof(ua_esc), ua ? ua : "?");
    snprintf(buf, sizeof(buf),
             "<!doctype html><meta charset=utf-8><title>cftunnel</title>"
             "<style>body{font:16px system-ui;max-width:40em;margin:3em auto}</style>"
             "<h1>Hallo aus cftunnel</h1>"
             "<p>Dieser Request kam ohne cloudflared durch den Tunnel.</p>"
             "<ul><li>Host: %s</li><li>Client-IP: %s</li><li>User-Agent: %s</li><li>Aufrufe: %u</li></ul>",
             host_esc, ip_esc, ua_esc, ++g_hits);
    cft_res_header(res, "Content-Type", "text/html; charset=utf-8");
    cft_res_header(res, "Cache-Control", "no-store");
    cft_res_print(res, buf);
}

int main(int argc, char **argv) {
    const char *token = getenv("CF_TUNNEL_TOKEN");
    if (!token) token = getenv("CFT_TOKEN");
    if (!token && argc > 1) {
        fprintf(stderr, "warning: passing the token on the command line exposes it in ps; prefer CF_TUNNEL_TOKEN\n");
        token = argv[1];
    }
    if (!token) {
        fprintf(stderr, "usage: CF_TUNNEL_TOKEN=<tunnel-token> %s  (or pass <tunnel-token> as argv[1])\n", argv[0]);
        return 2;
    }
    cft_config_t cfg = {.token = token, .handler = handler};
    /* Test hooks: CFT_EDGE_HOST / CFT_EDGE_PORT (e.g. a local forwarder) and CFT_IDLE_MS. */
    if (getenv("CFT_EDGE_HOST")) cfg.edge_host = getenv("CFT_EDGE_HOST");
    if (getenv("CFT_EDGE_PORT")) cfg.edge_port = (uint16_t)atoi(getenv("CFT_EDGE_PORT"));
    if (getenv("CFT_IDLE_MS")) cfg.idle_timeout_ms = (uint32_t)atoi(getenv("CFT_IDLE_MS"));
    g_tunnel = cft_tunnel_new(&cfg);
    if (!g_tunnel) return 1;

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa = {.sa_handler = on_signal};
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    /* Reconnect policy:
     *  - errors: exponential backoff (1 s .. 60 s) with equal jitter (half fixed, half random, so devices that lost the edge together do not return together), at least the edge's retryAfter hint; reset after a run that lasted > 60 s
     *  - CFT_DRAINED (the edge asked us to move): a short delay with jitter, and at most MAX_DRAINS_PER_MIN of those per
     *    minute; beyond that it is treated like an error so a misbehaving edge cannot make us storm it. */
    enum { MAX_DRAINS_PER_MIN = 5 };
    unsigned backoff = 1, drains = 0; /* seconds */
    time_t window_start = time(NULL);
    srand((unsigned)time(NULL) ^ (unsigned)getpid());
    while (!g_quit) {
        time_t started = time(NULL);
        int rc = cft_tunnel_run(g_tunnel);
        if (rc == 0 || g_quit) break;
        time_t now = time(NULL);
        if (now - started > 60) backoff = 1;
        unsigned wait_ms;
        if (now - window_start >= 60) {
            window_start = now;
            drains = 0;
        }
        if (rc == CFT_DRAINED && drains < MAX_DRAINS_PER_MIN) {
            drains++;
            wait_ms = 200 + (unsigned)rand() % 800;
            fprintf(stderr, "edge asked to reconnect, in %u ms\n", wait_ms);
        } else {
            if (rc != CFT_DRAINED && !cft_tunnel_should_retry(g_tunnel)) {
                fprintf(stderr, "edge says do not retry (%d), giving up\n", rc);
                break;
            }
            wait_ms = cft_tunnel_retry_after_ms(g_tunnel);
            unsigned half_ms = backoff * 500;
            unsigned jittered_ms = half_ms + (unsigned)rand() % (half_ms + 1);
            if (wait_ms < jittered_ms) wait_ms = jittered_ms;
            fprintf(stderr, "tunnel ended (%d), reconnecting in %u ms\n", rc, wait_ms);
            backoff = backoff * 2 > 60 ? 60 : backoff * 2;
        }
        for (unsigned i = 0; i < wait_ms / 100 && !g_quit; i++) usleep(100 * 1000);
    }
    cft_tunnel_free(g_tunnel);
    return 0;
}
