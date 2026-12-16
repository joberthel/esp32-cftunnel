#include "cft_token.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include <mbedtls/platform_util.h>

static int b64_val(char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
}

long cft_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap) {
    uint32_t acc = 0;
    int bits = 0;
    size_t n = 0;
    for (size_t i = 0; i < in_len; i++) {
        char c = in[i];
        if (c == '=') break;
        if (isspace((unsigned char)c)) continue;
        int v = b64_val(c);
        if (v < 0) return -1;
        acc = (acc << 6) | (uint32_t)v;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            if (n >= out_cap) return -1;
            out[n++] = (uint8_t)(acc >> bits);
        }
    }
    return (long)n;
}

long cft_b64_encode_raw(const uint8_t *in, size_t in_len, char *out, size_t out_cap) {
    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t need = (in_len * 4 + 2) / 3;
    if (need + 1 > out_cap) return -1;
    size_t o = 0;
    for (size_t i = 0; i < in_len; i += 3) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < in_len) v |= (uint32_t)in[i + 1] << 8;
        if (i + 2 < in_len) v |= in[i + 2];
        out[o++] = tbl[(v >> 18) & 63];
        out[o++] = tbl[(v >> 12) & 63];
        if (i + 1 < in_len) out[o++] = tbl[(v >> 6) & 63];
        if (i + 2 < in_len) out[o++] = tbl[v & 63];
    }
    out[o] = 0;
    return (long)o;
}

/* Find "key": "value" in a flat JSON object. Values in tokens need no unescaping. */
static bool json_str(const char *json, const char *key, const char **val, size_t *len) {
    size_t klen = strlen(key);
    for (const char *p = json; (p = strchr(p, '"')) != NULL; p++) {
        if (strncmp(p + 1, key, klen) != 0 || p[1 + klen] != '"') continue;
        const char *q = p + 2 + klen;
        while (isspace((unsigned char)*q)) q++;
        if (*q++ != ':') continue;
        while (isspace((unsigned char)*q)) q++;
        if (*q++ != '"') return false;
        const char *end = strchr(q, '"');
        if (!end) return false;
        *val = q;
        *len = (size_t)(end - q);
        return true;
    }
    return false;
}

static bool parse_uuid(const char *s, size_t len, uint8_t out[16]) {
    size_t n = 0;
    int hi = -1;
    for (size_t i = 0; i < len; i++) {
        char c = s[i];
        if (c == '-') continue;
        int v = isdigit((unsigned char)c) ? c - '0'
              : (c >= 'a' && c <= 'f') ? c - 'a' + 10
              : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
        if (v < 0) return false;
        if (hi < 0) {
            hi = v;
        } else {
            if (n >= 16) return false;
            out[n++] = (uint8_t)(hi << 4 | v);
            hi = -1;
        }
    }
    return n == 16 && hi < 0;
}

bool cft_token_parse(const char *token, cft_token_t *out) {
    if (!out) return false;
    memset(out, 0, sizeof(*out));
    if (!token) return false;
    size_t tlen = strlen(token);
    char *json = malloc(tlen + 1);
    if (!json) return false;
    long n = cft_b64_decode(token, tlen, (uint8_t *)json, tlen);
    bool ok = false;
    if (n > 0) {
        json[n] = 0;
        const char *v;
        size_t vlen;
        if (json_str(json, "a", &v, &vlen) && vlen < sizeof(out->account_tag)) {
            memcpy(out->account_tag, v, vlen);
            if (json_str(json, "s", &v, &vlen)) {
                long sl = cft_b64_decode(v, vlen, out->secret, sizeof(out->secret));
                if (sl > 0) {
                    out->secret_len = (size_t)sl;
                    ok = json_str(json, "t", &v, &vlen) && parse_uuid(v, vlen, out->tunnel_id);
                }
            }
        }
    }
    mbedtls_platform_zeroize(json, tlen + 1); /* holds the tunnel secret */
    free(json);
    if (!ok) mbedtls_platform_zeroize(out, sizeof(*out));
    return ok;
}
