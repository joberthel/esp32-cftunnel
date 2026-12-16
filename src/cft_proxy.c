/*
 * Local HTTP/1.1 reverse-proxy handler for cftunnel.
 *
 * The handler snapshots the incoming request inside the tunnel event loop,
 * defers the response with cft_res_defer(), and hands the work off to a
 * detached worker thread (pthread on POSIX, FreeRTOS task on ESP-IDF).
 * Once upstream status and headers are received, the upstream socket is
 * switched to O_NONBLOCK and streamed back through cft_res_stream() so the
 * tunnel event loop never blocks.
 */
#include "cft_proxy.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#ifndef ESP_PLATFORM
#include <netinet/tcp.h>
#include <pthread.h>
#else
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#endif
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <unistd.h>

#include "cft_port.h"

#define PROXY_DEFAULT_HOST "127.0.0.1"
#define PROXY_DEFAULT_TIMEOUT_MS 10000u
#define PROXY_DEFAULT_WORKER_STACK 6144u
#define PROXY_DEFAULT_MAX_CONCURRENT 4u
#define PROXY_MAX_HDR_BUF 8192u
#define PROXY_MAX_INTERIM_RESPONSES 8u
#define PROXY_CHUNK_LINE_BUF 512u
#define PROXY_READ_CAP 65536u

typedef struct {
    uint8_t *p;
    size_t len;
    size_t cap;
} pbuf_t;

typedef struct {
    char *host;
    uint16_t port;
    uint32_t timeout_ms;
    bool is_head;
    bool slot_held;
    uint8_t *req_buf;
    size_t req_len;
    cft_deferred_t *d;
} proxy_job_t;

static uint32_t proxy_active_workers = 0;

typedef enum {
    FRAME_CLEN = 0,
    FRAME_CHUNKED,
    FRAME_EOF,
} frame_mode_t;

typedef enum {
    CHUNK_SIZE = 0,
    CHUNK_DATA,
    CHUNK_DATA_CR,
    CHUNK_DATA_LF,
    CHUNK_TRAILER,
    CHUNK_DONE,
} chunk_state_t;

typedef struct {
    int fd;
    uint32_t timeout_ms;
    uint32_t last_rx_ms;
    frame_mode_t mode;
    uint64_t remaining; /* FRAME_CLEN */
    chunk_state_t cstate;
    uint64_t chunk_rem; /* FRAME_CHUNKED */
    uint8_t *buf;
    size_t buf_pos;
    size_t buf_len;
    size_t buf_cap;
} proxy_stream_t;

typedef struct {
    const char *name;
    const char *value;
} parsed_hdr_t;

/* ------------------------------------------------------------------ helpers */

static bool past_deadline(uint32_t deadline) { return (int32_t)(cft_now_ms() - deadline) > 0; }

static bool pbuf_append(pbuf_t *b, const void *data, size_t len) {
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
        uint8_t *p = realloc(b->p, cap);
        if (!p) return false;
        b->p = p;
        b->cap = cap;
    }
    memcpy(b->p + b->len, data, len);
    b->len = need;
    return true;
}

static bool pbuf_printf(pbuf_t *b, const char *fmt, ...) {
    char tmp[256];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(tmp, sizeof(tmp), fmt, ap);
    va_end(ap);
    if (n < 0) return false;
    if ((size_t)n < sizeof(tmp)) return pbuf_append(b, tmp, (size_t)n);

    char *heap = malloc((size_t)n + 1);
    if (!heap) return false;
    va_start(ap, fmt);
    vsnprintf(heap, (size_t)n + 1, fmt, ap);
    va_end(ap);
    bool ok = pbuf_append(b, heap, (size_t)n);
    free(heap);
    return ok;
}

static bool is_tchar(unsigned char c) {
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) return true;
    switch (c) {
    case '!':
    case '#':
    case '$':
    case '%':
    case '&':
    case '\'':
    case '*':
    case '+':
    case '-':
    case '.':
    case '^':
    case '_':
    case '`':
    case '|':
    case '~':
        return true;
    default:
        return false;
    }
}

static bool is_valid_token(const char *s) {
    if (!s || !*s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (!is_tchar(*p)) return false;
    }
    return true;
}

static bool has_ctl(const char *s, bool allow_htab) {
    if (!s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p == '\t' && allow_htab) continue;
        if (*p < 0x20 || *p == 0x7f) return true;
    }
    return false;
}

static bool has_ctl_or_space(const char *s) {
    if (!s) return false;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        if (*p <= 0x20 || *p == 0x7f) return true;
    }
    return false;
}

static bool has_prefix_ci(const char *s, const char *prefix) {
    return strncasecmp(s, prefix, strlen(prefix)) == 0;
}

static bool is_hop_by_hop(const char *name) {
    static const char *const hop[] = {
        "connection",       "keep-alive",         "proxy-authenticate",
        "proxy-authorization", "proxy-connection", "te",
        "trailer",          "transfer-encoding",  "upgrade",
    };
    for (size_t i = 0; i < sizeof(hop) / sizeof(hop[0]); i++) {
        if (strcasecmp(name, hop[i]) == 0) return true;
    }
    return false;
}

static bool is_cf_internal(const char *name) {
    return name[0] == ':' || has_prefix_ci(name, "cf-cloudflared-") || has_prefix_ci(name, "cf-int-") ||
           has_prefix_ci(name, "cf-proxy-");
}

static bool is_safe_req_header(const char *name) {
    if (!is_valid_token(name)) return false;
    if (strcasecmp(name, "host") == 0 || strcasecmp(name, "content-length") == 0 || strcasecmp(name, "expect") == 0)
        return false;
    if (has_prefix_ci(name, "proxy-")) return false;
    return !is_hop_by_hop(name) && !is_cf_internal(name);
}

static bool parse_u64_dec(const char *s, uint64_t *out) {
    if (!s || !*s) return false;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        uint64_t d = (uint64_t)(*p - '0');
        if (v > (UINT64_MAX - d) / 10) return false;
        v = v * 10 + d;
    }
    *out = v;
    return true;
}

static void u64_to_dec(uint64_t v, char *out, size_t out_sz) {
    char tmp[24];
    size_t n = 0;
    do {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    } while (v > 0 && n < sizeof(tmp));
    size_t pos = 0;
    while (n > 0 && pos + 1 < out_sz) out[pos++] = tmp[--n];
    if (out_sz > 0) out[pos] = '\0';
}

static bool proxy_slot_acquire(uint8_t max_concurrent) {
    uint32_t limit = max_concurrent ? (uint32_t)max_concurrent : PROXY_DEFAULT_MAX_CONCURRENT;
    cft_lock();
    bool ok = proxy_active_workers < limit;
    if (ok) proxy_active_workers++;
    cft_unlock();
    return ok;
}

static void proxy_slot_release(void) {
    cft_lock();
    if (proxy_active_workers > 0) proxy_active_workers--;
    cft_unlock();
}

uint32_t cft_proxy_active_workers(void) {
    cft_lock();
    uint32_t n = proxy_active_workers;
    cft_unlock();
    return n;
}

static void job_free(proxy_job_t *job) {
    if (!job) return;
    if (job->slot_held) {
        job->slot_held = false;
        proxy_slot_release();
    }
    free(job->host);
    free(job->req_buf);
    free(job);
}

static void complete_error(proxy_job_t *job, int status, const char *msg) {
    cft_deferred_t *d = job->d;
    cft_response_t *r = cft_deferred_response(d);
    cft_res_reset_headers(r);
    cft_res_status(r, status);
    cft_res_header(r, "Content-Type", "text/plain");
    cft_res_print(r, msg);
    job_free(job);
    (void)cft_deferred_complete(d);
}

/* ----------------------------------------------------------- streaming body */

static void proxy_stream_cleanup(void *ctx) {
    proxy_stream_t *ps = ctx;
    if (!ps) return;
    if (ps->fd >= 0) {
        close(ps->fd);
        ps->fd = -1;
    }
    free(ps->buf);
    ps->buf = NULL;
    free(ps);
}

static int stream_recv_raw(proxy_stream_t *ps, uint8_t *dst, size_t cap) {
    for (;;) {
        ssize_t n = recv(ps->fd, dst, cap, 0);
        if (n > 0) {
            ps->last_rx_ms = cft_now_ms();
            return (int)n;
        }
        if (n == 0) return 0;
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if ((uint32_t)(cft_now_ms() - ps->last_rx_ms) > ps->timeout_ms) {
                CFT_LOGW("proxy upstream stream idle timeout (%u ms)", (unsigned)ps->timeout_ms);
                return -1;
            }
            return CFT_AGAIN;
        }
        return -1;
    }
}

static int chunk_recv_into_buf(proxy_stream_t *ps) {
    if (!ps->buf) {
        ps->buf = malloc(PROXY_CHUNK_LINE_BUF);
        if (!ps->buf) return -1;
        ps->buf_cap = PROXY_CHUNK_LINE_BUF;
        ps->buf_pos = 0;
        ps->buf_len = 0;
    } else if (ps->buf_pos == ps->buf_len) {
        ps->buf_pos = 0;
        ps->buf_len = 0;
    } else if (ps->buf_pos > 0) {
        size_t rem = ps->buf_len - ps->buf_pos;
        memmove(ps->buf, ps->buf + ps->buf_pos, rem);
        ps->buf_pos = 0;
        ps->buf_len = rem;
    }
    if (ps->buf_len >= ps->buf_cap) return -1;
    int rc = stream_recv_raw(ps, ps->buf + ps->buf_len, ps->buf_cap - ps->buf_len);
    if (rc > 0) {
        ps->buf_len += (size_t)rc;
        return 1;
    }
    return rc;
}

static bool parse_chunk_size_line(const uint8_t *line, size_t len, uint64_t *size_out) {
    if (len > 0 && line[len - 1] == '\r') len--;
    size_t i = 0;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
    uint64_t v = 0;
    bool any = false;
    while (i < len) {
        uint8_t c = line[i];
        int d = -1;
        if (c >= '0' && c <= '9') d = c - '0';
        else if (c >= 'a' && c <= 'f') d = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') d = c - 'A' + 10;
        else break;
        any = true;
        if (v > (UINT64_MAX - (uint64_t)d) / 16) return false;
        v = v * 16 + (uint64_t)d;
        i++;
    }
    if (!any) return false;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
    if (i < len && line[i] != ';') return false;
    *size_out = v;
    return true;
}

static int read_chunked(proxy_stream_t *ps, uint8_t *out, size_t len) {
    size_t written = 0;
    while (written < len) {
        switch (ps->cstate) {
        case CHUNK_DONE:
            return (int)written;

        case CHUNK_SIZE: {
            uint8_t *nl = NULL;
            if (ps->buf_pos < ps->buf_len)
                nl = memchr(ps->buf + ps->buf_pos, '\n', ps->buf_len - ps->buf_pos);
            if (!nl) {
                int rr = chunk_recv_into_buf(ps);
                if (rr == CFT_AGAIN) return written > 0 ? (int)written : CFT_AGAIN;
                if (rr <= 0) return -1;
                continue;
            }
            size_t line_len = (size_t)(nl - (ps->buf + ps->buf_pos));
            uint64_t sz = 0;
            if (!parse_chunk_size_line(ps->buf + ps->buf_pos, line_len, &sz)) return -1;
            ps->buf_pos = (size_t)(nl - ps->buf) + 1;
            if (sz == 0) {
                ps->cstate = CHUNK_TRAILER;
            } else {
                ps->chunk_rem = sz;
                ps->cstate = CHUNK_DATA;
            }
            break;
        }

        case CHUNK_DATA: {
            size_t space = len - written;
            if (ps->buf_pos < ps->buf_len) {
                size_t avail = ps->buf_len - ps->buf_pos;
                size_t take = space < avail ? space : avail;
                if ((uint64_t)take > ps->chunk_rem) take = (size_t)ps->chunk_rem;
                memcpy(out + written, ps->buf + ps->buf_pos, take);
                ps->buf_pos += take;
                ps->chunk_rem -= take;
                written += take;
                if (ps->buf_pos == ps->buf_len) ps->buf_pos = ps->buf_len = 0;
            } else {
                size_t want = space;
                if ((uint64_t)want > ps->chunk_rem) want = (size_t)ps->chunk_rem;
                int n = stream_recv_raw(ps, out + written, want);
                if (n == CFT_AGAIN) return written > 0 ? (int)written : CFT_AGAIN;
                if (n <= 0) return -1; /* premature EOF or socket error */
                ps->chunk_rem -= (size_t)n;
                written += (size_t)n;
            }
            if (ps->chunk_rem == 0) ps->cstate = CHUNK_DATA_CR;
            break;
        }

        case CHUNK_DATA_CR: {
            if (ps->buf_pos >= ps->buf_len) {
                int rr = chunk_recv_into_buf(ps);
                if (rr == CFT_AGAIN) return written > 0 ? (int)written : CFT_AGAIN;
                if (rr <= 0) return -1;
            }
            uint8_t c = ps->buf[ps->buf_pos++];
            if (c == '\r') ps->cstate = CHUNK_DATA_LF;
            else if (c == '\n') ps->cstate = CHUNK_SIZE;
            else return -1;
            break;
        }

        case CHUNK_DATA_LF: {
            if (ps->buf_pos >= ps->buf_len) {
                int rr = chunk_recv_into_buf(ps);
                if (rr == CFT_AGAIN) return written > 0 ? (int)written : CFT_AGAIN;
                if (rr <= 0) return -1;
            }
            uint8_t c = ps->buf[ps->buf_pos++];
            if (c != '\n') return -1;
            ps->cstate = CHUNK_SIZE;
            break;
        }

        case CHUNK_TRAILER: {
            uint8_t *nl = NULL;
            if (ps->buf_pos < ps->buf_len)
                nl = memchr(ps->buf + ps->buf_pos, '\n', ps->buf_len - ps->buf_pos);
            if (!nl) {
                int rr = chunk_recv_into_buf(ps);
                if (rr == CFT_AGAIN) return written > 0 ? (int)written : CFT_AGAIN;
                if (rr <= 0) return -1;
                continue;
            }
            size_t line_len = (size_t)(nl - (ps->buf + ps->buf_pos));
            bool empty = (line_len == 0) || (line_len == 1 && ps->buf[ps->buf_pos] == '\r');
            ps->buf_pos = (size_t)(nl - ps->buf) + 1;
            if (empty) ps->cstate = CHUNK_DONE;
            break;
        }
        }
    }
    return (int)written;
}

static int proxy_stream_read(void *ctx, uint8_t *out, size_t len) {
    proxy_stream_t *ps = ctx;
    if (len == 0) return 0;
    if (len > PROXY_READ_CAP) len = PROXY_READ_CAP;

    if (ps->mode == FRAME_CHUNKED) return read_chunked(ps, out, len);

    if (ps->mode == FRAME_CLEN) {
        if (ps->remaining == 0) return 0;
        if ((uint64_t)len > ps->remaining) len = (size_t)ps->remaining;
    }

    if (ps->buf_pos < ps->buf_len) {
        size_t avail = ps->buf_len - ps->buf_pos;
        size_t take = len < avail ? len : avail;
        memcpy(out, ps->buf + ps->buf_pos, take);
        ps->buf_pos += take;
        if (ps->buf_pos == ps->buf_len) {
            free(ps->buf);
            ps->buf = NULL;
            ps->buf_pos = ps->buf_len = ps->buf_cap = 0;
        }
        if (ps->mode == FRAME_CLEN) ps->remaining -= take;
        return (int)take;
    }

    int n = stream_recv_raw(ps, out, len);
    if (n > 0) {
        if (ps->mode == FRAME_CLEN) ps->remaining -= (size_t)n;
        return n;
    }
    if (n == 0) return ps->mode == FRAME_CLEN && ps->remaining > 0 ? -1 : 0;
    return n; /* CFT_AGAIN or -1 */
}

/* ----------------------------------------------------------- upstream socket */

static void set_socket_timeouts(int fd, uint32_t timeout_ms) {
    struct timeval tv = {
        .tv_sec = (time_t)(timeout_ms / 1000u),
        .tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u),
    };
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
#ifdef SO_NOSIGPIPE
    (void)setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
}

static bool set_rem_sock_timeout(int fd, int optname, uint32_t deadline) {
    int32_t rem = (int32_t)(deadline - cft_now_ms());
    if (rem <= 0) return false;
    struct timeval tv = {
        .tv_sec = (time_t)((uint32_t)rem / 1000u),
        .tv_usec = (suseconds_t)(((uint32_t)rem % 1000u) * 1000u),
    };
    (void)setsockopt(fd, SOL_SOCKET, optname, &tv, sizeof(tv));
    return true;
}

static int connect_upstream(const char *host, uint16_t port, uint32_t timeout_ms) {
    char port_str[8];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);
    struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM, .ai_protocol = IPPROTO_TCP};
    struct addrinfo *res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) {
        CFT_LOGE("proxy: cannot resolve %s:%s", host, port_str);
        return -1;
    }

    uint32_t deadline = cft_now_ms() + timeout_ms;
    int connected_fd = -1;

    for (struct addrinfo *ai = res; ai && connected_fd < 0; ai = ai->ai_next) {
        if (past_deadline(deadline)) break;
        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        if (fd >= FD_SETSIZE) {
            close(fd);
            continue;
        }
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
            close(fd);
            continue;
        }
        int crc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        bool ok = (crc == 0);
        if (!ok && (errno == EINPROGRESS || errno == EWOULDBLOCK)) {
            for (;;) {
                int32_t rem = (int32_t)(deadline - cft_now_ms());
                if (rem <= 0) break;
                uint32_t rem_ms = (uint32_t)rem;
                if (rem_ms > 200u) rem_ms = 200u;
                fd_set wfds;
                FD_ZERO(&wfds);
                FD_SET(fd, &wfds);
                struct timeval tv = {
                    .tv_sec = (time_t)(rem_ms / 1000u),
                    .tv_usec = (suseconds_t)((rem_ms % 1000u) * 1000u),
                };
                int sr = select(fd + 1, NULL, &wfds, NULL, &tv);
                if (sr < 0 && errno != EINTR) break;
                if (sr > 0) {
                    int err = 0;
                    socklen_t el = sizeof(err);
                    ok = (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0);
                    break;
                }
            }
        }
        if (!ok) {
            close(fd);
            continue;
        }
        if (fcntl(fd, F_SETFL, fl & ~O_NONBLOCK) != 0) {
            close(fd);
            continue;
        }
        set_socket_timeouts(fd, timeout_ms);
        connected_fd = fd;
    }

    freeaddrinfo(res);
    return connected_fd;
}

static bool send_all(int fd, const uint8_t *data, size_t len, uint32_t deadline) {
    size_t sent = 0;
#ifdef MSG_NOSIGNAL
    const int flags = MSG_NOSIGNAL;
#else
    const int flags = 0;
#endif
    while (sent < len) {
        if (!set_rem_sock_timeout(fd, SO_SNDTIMEO, deadline)) return false;
        ssize_t n = send(fd, data + sent, len - sent, flags);
        if (n > 0) {
            sent += (size_t)n;
            continue;
        }
        if (n < 0 && errno == EINTR) continue;
        return false;
    }
    return true;
}

static bool find_hdr_end(const uint8_t *buf, size_t scan_from, size_t len, size_t *hdr_end_out) {
    for (size_t i = scan_from; i + 3 < len; i++) {
        if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') {
            *hdr_end_out = i + 4;
            return true;
        }
    }
    return false;
}

static bool read_response_headers(int fd, uint8_t **buf_io, size_t *cap_io, size_t *len_io, size_t *hdr_end_out,
                                  uint32_t deadline) {
    uint8_t *buf = *buf_io;
    size_t cap = *cap_io;
    size_t len = *len_io;

    if (!buf) {
        cap = 1024;
        buf = malloc(cap);
        if (!buf) return false;
        len = 0;
    }

    if (find_hdr_end(buf, 0, len, hdr_end_out)) {
        *buf_io = buf;
        *cap_io = cap;
        *len_io = len;
        return true;
    }

    for (;;) {
        if (past_deadline(deadline)) goto fail;
        if (len == cap) {
            if (cap >= PROXY_MAX_HDR_BUF) {
                CFT_LOGW("proxy: upstream response headers exceeded %u bytes", PROXY_MAX_HDR_BUF);
                goto fail;
            }
            size_t next_cap = cap * 2;
            if (next_cap > PROXY_MAX_HDR_BUF) next_cap = PROXY_MAX_HDR_BUF;
            uint8_t *nb = realloc(buf, next_cap);
            if (!nb) goto fail;
            buf = nb;
            cap = next_cap;
        }
        if (!set_rem_sock_timeout(fd, SO_RCVTIMEO, deadline)) goto fail;
        ssize_t n = recv(fd, buf + len, cap - len, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto fail;
        size_t scan_from = len >= 3 ? len - 3 : 0;
        len += (size_t)n;
        if (find_hdr_end(buf, scan_from, len, hdr_end_out)) {
            *buf_io = buf;
            *cap_io = cap;
            *len_io = len;
            return true;
        }
    }

fail:
    free(buf);
    *buf_io = NULL;
    *cap_io = 0;
    *len_io = 0;
    return false;
}

/* Return true if `name` matches any comma-separated token in `conn_vals`. */
static bool header_in_connection_list(const char *name, const char **conn_vals, size_t nconn) {
    size_t name_len = strlen(name);
    for (size_t i = 0; i < nconn; i++) {
        const char *p = conn_vals[i];
        while (*p) {
            while (*p == ' ' || *p == '\t' || *p == ',') p++;
            if (!*p) break;
            const char *tok = p;
            while (*p && *p != ',') p++;
            const char *end = p;
            while (end > tok && (end[-1] == ' ' || end[-1] == '\t')) end--;
            size_t tok_len = (size_t)(end - tok);
            if (tok_len == name_len && strncasecmp(name, tok, tok_len) == 0) return true;
        }
    }
    return false;
}

/* Parse HTTP/1.x status line and headers in place inside `buf[0..hdr_end)`. */
static bool parse_response_headers(uint8_t *buf, size_t hdr_end, int *status_out, bool *chunked_out,
                                   int64_t *clen_out, parsed_hdr_t **hdrs_out, size_t *nhdrs_out) {
    char *p = (char *)buf;
    char *end = (char *)buf + hdr_end;

    char *eol = memchr(p, '\n', (size_t)(end - p));
    if (!eol || eol == p || eol[-1] != '\r') return false;
    size_t status_len = (size_t)(eol - 1 - p);
    if (memchr(p, '\0', status_len) != NULL) return false;
    eol[-1] = '\0';

    if (strncmp(p, "HTTP/1.", 7) != 0 || (p[7] != '0' && p[7] != '1') || p[8] != ' ') return false;
    char *sp = p + 9;
    while (*sp == ' ') sp++;
    if (!isdigit((unsigned char)sp[0]) || !isdigit((unsigned char)sp[1]) || !isdigit((unsigned char)sp[2]))
        return false;
    if (sp[3] != '\0' && sp[3] != ' ') return false;
    int status = (sp[0] - '0') * 100 + (sp[1] - '0') * 10 + (sp[2] - '0');
    if (status < 100 || status == 101 || status > 599) return false;

    *status_out = status;
    *chunked_out = false;
    *clen_out = -1;

    size_t cap = 16, nhdrs = 0;
    parsed_hdr_t *hdrs = malloc(cap * sizeof(*hdrs));
    if (!hdrs) return false;
    const char **conn_vals = NULL;
    size_t nconn = 0, conn_cap = 0;

    p = eol + 1;
    while (p < end) {
        eol = memchr(p, '\n', (size_t)(end - p));
        if (!eol || eol == p || eol[-1] != '\r') goto err;
        size_t line_len = (size_t)(eol - 1 - p);
        if (line_len == 0) break; /* empty line terminating header block */
        if (memchr(p, '\0', line_len) != NULL) goto err;
        eol[-1] = '\0';

        char *colon = strchr(p, ':');
        if (!colon || colon == p) goto err;
        *colon = '\0';
        char *name = p;
        if (!is_valid_token(name)) goto err;
        char *val = colon + 1;
        while (*val == ' ' || *val == '\t') val++;
        size_t vlen = strlen(val);
        while (vlen > 0 && (val[vlen - 1] == ' ' || val[vlen - 1] == '\t')) val[--vlen] = '\0';
        if (has_ctl(val, true)) goto err;

        if (strcasecmp(name, "Transfer-Encoding") == 0) {
            if (*chunked_out || strcasecmp(val, "chunked") != 0) goto err;
            *chunked_out = true;
        } else if (strcasecmp(name, "Content-Length") == 0) {
            uint64_t v = 0;
            if (!parse_u64_dec(val, &v) || v > (uint64_t)INT64_MAX) goto err;
            if (*clen_out != -1 && *clen_out != (int64_t)v) goto err;
            *clen_out = (int64_t)v;
        } else if (strcasecmp(name, "Connection") == 0) {
            if (nconn == conn_cap) {
                size_t ncap = conn_cap ? conn_cap * 2 : 4;
                const char **nc = realloc((void *)conn_vals, ncap * sizeof(*conn_vals));
                if (!nc) goto err;
                conn_vals = nc;
                conn_cap = ncap;
            }
            conn_vals[nconn++] = val;
        } else if (!is_hop_by_hop(name) && !is_cf_internal(name)) {
            if (nhdrs == cap) {
                size_t ncap = cap * 2;
                parsed_hdr_t *nh = realloc(hdrs, ncap * sizeof(*hdrs));
                if (!nh) goto err;
                hdrs = nh;
                cap = ncap;
            }
            hdrs[nhdrs].name = name;
            hdrs[nhdrs].value = val;
            nhdrs++;
        }
        p = eol + 1;
    }

    if (nconn > 0) {
        size_t out = 0;
        for (size_t i = 0; i < nhdrs; i++) {
            if (!header_in_connection_list(hdrs[i].name, conn_vals, nconn)) {
                hdrs[out++] = hdrs[i];
            }
        }
        nhdrs = out;
    }
    free((void *)conn_vals);

    *hdrs_out = hdrs;
    *nhdrs_out = nhdrs;
    return true;

err:
    free((void *)conn_vals);
    free(hdrs);
    return false;
}

static void run_proxy_job(proxy_job_t *job) {
    uint32_t deadline = cft_now_ms() + job->timeout_ms;
    int fd = connect_upstream(job->host, job->port, job->timeout_ms);
    if (fd < 0) {
        complete_error(job, 502, "Bad Gateway\n");
        return;
    }

    if (!send_all(fd, job->req_buf, job->req_len, deadline)) {
        close(fd);
        complete_error(job, 502, "Bad Gateway\n");
        return;
    }
    free(job->req_buf);
    job->req_buf = NULL;

    uint8_t *hdr_buf = NULL;
    size_t buf_cap = 0, buf_len = 0, hdr_end = 0;
    int status = 0;
    bool is_chunked = false;
    int64_t clen = -1;
    parsed_hdr_t *hdrs = NULL;
    size_t nhdrs = 0;

    for (unsigned interim = 0;; interim++) {
        if (!read_response_headers(fd, &hdr_buf, &buf_cap, &buf_len, &hdr_end, deadline)) {
            close(fd);
            complete_error(job, 502, "Bad Gateway\n");
            return;
        }
        if (!parse_response_headers(hdr_buf, hdr_end, &status, &is_chunked, &clen, &hdrs, &nhdrs)) {
            free(hdr_buf);
            close(fd);
            complete_error(job, 502, "Bad Gateway\n");
            return;
        }
        if (status >= 200) break;
        /* Skip interim 1xx response (101 is rejected in parse_response_headers) */
        free(hdrs);
        hdrs = NULL;
        nhdrs = 0;
        if (interim >= PROXY_MAX_INTERIM_RESPONSES) {
            CFT_LOGW("proxy: too many interim 1xx responses");
            free(hdr_buf);
            close(fd);
            complete_error(job, 502, "Bad Gateway\n");
            return;
        }
        size_t rem = buf_len - hdr_end;
        if (rem > 0) memmove(hdr_buf, hdr_buf + hdr_end, rem);
        buf_len = rem;
        hdr_end = 0;
    }

    cft_response_t *r = cft_deferred_response(job->d);
    cft_res_status(r, status);
    for (size_t i = 0; i < nhdrs; i++) {
        int hrc = cft_res_header(r, hdrs[i].name, hdrs[i].value);
        if (hrc != 0) {
            CFT_LOGW("proxy: failed copying response header %s (%d)", hdrs[i].name, hrc);
            free(hdrs);
            free(hdr_buf);
            close(fd);
            complete_error(job, 502, "upstream header error\n");
            return;
        }
    }
    if (!is_chunked && clen >= 0 && status != 204 && status != 304) {
        char clen_str[24];
        u64_to_dec((uint64_t)clen, clen_str, sizeof(clen_str));
        if (cft_res_header(r, "Content-Length", clen_str) != 0) {
            CFT_LOGW("proxy: failed setting Content-Length response header");
            free(hdrs);
            free(hdr_buf);
            close(fd);
            complete_error(job, 502, "upstream header error\n");
            return;
        }
    }
    free(hdrs);
    hdrs = NULL;

    bool no_body = job->is_head || status == 204 || status == 304 || (!is_chunked && clen == 0);
    proxy_stream_t *ps = NULL;
    if (!no_body) {
        ps = calloc(1, sizeof(*ps));
        if (!ps) {
            free(hdr_buf);
            close(fd);
            complete_error(job, 502, "Bad Gateway\n");
            return;
        }
        size_t rem_len = buf_len - hdr_end;
        if (rem_len > 0 || is_chunked) {
            size_t bcap = is_chunked && rem_len < PROXY_CHUNK_LINE_BUF ? PROXY_CHUNK_LINE_BUF : rem_len;
            if (bcap > 0) {
                ps->buf = malloc(bcap);
                if (!ps->buf) {
                    free(ps);
                    free(hdr_buf);
                    close(fd);
                    complete_error(job, 502, "Bad Gateway\n");
                    return;
                }
                if (rem_len > 0) memcpy(ps->buf, hdr_buf + hdr_end, rem_len);
                ps->buf_len = rem_len;
                ps->buf_cap = bcap;
            }
        }
        int fl = fcntl(fd, F_GETFL, 0);
        if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) != 0) {
            free(ps->buf);
            free(ps);
            free(hdr_buf);
            close(fd);
            complete_error(job, 502, "Bad Gateway\n");
            return;
        }
        ps->fd = fd;
        ps->timeout_ms = job->timeout_ms;
        ps->last_rx_ms = cft_now_ms();
        ps->mode = is_chunked ? FRAME_CHUNKED : (clen > 0 ? FRAME_CLEN : FRAME_EOF);
        ps->remaining = clen > 0 ? (uint64_t)clen : 0;
        ps->cstate = CHUNK_SIZE;
    } else {
        close(fd);
    }
    free(hdr_buf);

    if (ps) {
        if (cft_res_stream(r, proxy_stream_read, ps) != 0) {
            proxy_stream_cleanup(ps);
            complete_error(job, 502, "Bad Gateway\n");
            return;
        }
        cft_res_stream_cleanup(r, proxy_stream_cleanup);
    }

    cft_deferred_t *d = job->d;
    job_free(job);
    int crc = cft_deferred_complete(d);
    if (crc == CFT_ERR_GONE) {
        CFT_LOGD("proxy: visitor stream closed before upstream response completed");
    }
}

#ifdef ESP_PLATFORM
static void proxy_worker_task(void *arg) {
    run_proxy_job((proxy_job_t *)arg);
    vTaskDelete(NULL);
}
#else
static void *proxy_worker_thread(void *arg) {
    run_proxy_job((proxy_job_t *)arg);
    return NULL;
}
#endif

/* ----------------------------------------------------------- public handler */

void cft_proxy_handler(const cft_request_t *req, cft_response_t *res, void *user) {
    const cft_proxy_config_t *cfg = user;
    if (!cfg || cfg->port == 0) {
        cft_res_status(res, 502);
        cft_res_print(res, "Bad Gateway\n");
        return;
    }

    const char *method = cft_req_method(req);
    const char *path = cft_req_path(req);
    const char *host = cft_req_host(req);
    if (!method || !*method) method = "GET";
    if (!path || !*path) path = "/";
    if (!host || !*host) host = cft_req_header(req, "host");

    if (!is_valid_token(method) || (path[0] != '/' && strcmp(path, "*") != 0) || has_ctl_or_space(path) ||
        (host && has_ctl_or_space(host))) {
        cft_res_status(res, 400);
        cft_res_print(res, "Bad Request\n");
        return;
    }

    if (!proxy_slot_acquire(cfg->max_concurrent)) {
        CFT_LOGW("proxy: max_concurrent (%u) reached, rejecting request",
                 (unsigned)(cfg->max_concurrent ? cfg->max_concurrent : PROXY_DEFAULT_MAX_CONCURRENT));
        cft_res_status(res, 503);
        cft_res_header(res, "Content-Type", "text/plain");
        cft_res_print(res, "Service Unavailable\n");
        return;
    }

    size_t body_len = 0;
    const uint8_t *body = cft_req_body(req, &body_len);
    const char *upstream_host = (cfg->host && cfg->host[0]) ? cfg->host : PROXY_DEFAULT_HOST;

    pbuf_t req_buf = {0};
    bool ok = pbuf_printf(&req_buf, "%s %s HTTP/1.1\r\n", method, path);
    if (ok) {
        if (host && *host) {
            ok = pbuf_printf(&req_buf, "Host: %s\r\n", host);
        } else {
            bool bracket = strchr(upstream_host, ':') != NULL && upstream_host[0] != '[';
            if (cfg->port != 80) {
                ok = pbuf_printf(&req_buf, bracket ? "Host: [%s]:%u\r\n" : "Host: %s:%u\r\n", upstream_host,
                                 (unsigned)cfg->port);
            } else {
                ok = pbuf_printf(&req_buf, bracket ? "Host: [%s]\r\n" : "Host: %s\r\n", upstream_host);
            }
        }
    }
    if (ok) ok = pbuf_append(&req_buf, "Connection: close\r\n", 19);
    if (ok && (body_len > 0 || strcasecmp(method, "POST") == 0 || strcasecmp(method, "PUT") == 0 ||
               strcasecmp(method, "PATCH") == 0)) {
        char clen_str[24];
        u64_to_dec((uint64_t)body_len, clen_str, sizeof(clen_str));
        ok = pbuf_printf(&req_buf, "Content-Length: %s\r\n", clen_str);
    }

    size_t nhdrs = cft_req_header_count(req);
    for (size_t i = 0; ok && i < nhdrs; i++) {
        const char *name = NULL, *val = NULL;
        if (!cft_req_header_at(req, i, &name, &val) || !name || !val) continue;
        if (!is_safe_req_header(name)) continue;
        if (has_ctl(val, true)) continue;
        ok = pbuf_printf(&req_buf, "%s: %s\r\n", name, val);
    }

    if (ok) ok = pbuf_append(&req_buf, "\r\n", 2);
    if (ok && body_len > 0) ok = pbuf_append(&req_buf, body, body_len);

    if (!ok) {
        free(req_buf.p);
        proxy_slot_release();
        cft_res_status(res, 500);
        return;
    }

    proxy_job_t *job = calloc(1, sizeof(*job));
    if (!job) {
        free(req_buf.p);
        proxy_slot_release();
        cft_res_status(res, 500);
        return;
    }
    job->slot_held = true;
    job->req_buf = req_buf.p;
    job->req_len = req_buf.len;

    job->host = strdup(upstream_host);
    if (!job->host) {
        job_free(job);
        cft_res_status(res, 500);
        return;
    }
    job->port = cfg->port;
    job->timeout_ms = cfg->timeout_ms ? cfg->timeout_ms : PROXY_DEFAULT_TIMEOUT_MS;
    job->is_head = (strcasecmp(method, "HEAD") == 0);

    cft_deferred_t *d = cft_res_defer(res);
    if (!d) {
        job_free(job);
        cft_res_status(res, 500);
        return;
    }
    job->d = d;

#ifdef ESP_PLATFORM
    uint32_t stack = cfg->worker_stack ? cfg->worker_stack : PROXY_DEFAULT_WORKER_STACK;
    if (xTaskCreate(proxy_worker_task, "cft_proxy", stack, job, 5, NULL) != pdPASS) {
        CFT_LOGE("proxy: xTaskCreate failed");
        complete_error(job, 502, "Bad Gateway\n");
    }
#else
    (void)cfg->worker_stack;
    pthread_t th;
    pthread_attr_t attr;
    if (pthread_attr_init(&attr) != 0) {
        complete_error(job, 502, "Bad Gateway\n");
        return;
    }
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    int rc = pthread_create(&th, &attr, proxy_worker_thread, job);
    pthread_attr_destroy(&attr);
    if (rc != 0) {
        CFT_LOGE("proxy: pthread_create failed (%d)", rc);
        complete_error(job, 502, "Bad Gateway\n");
    }
#endif
}
