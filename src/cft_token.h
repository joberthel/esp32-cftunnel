#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char account_tag[64];
    uint8_t secret[64];
    size_t secret_len;
    uint8_t tunnel_id[16];
} cft_token_t;

/* Decode base64 (standard or URL alphabet, padding optional). Returns bytes written or -1. */
long cft_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap);

/* Encode raw (unpadded) standard base64. Returns chars written (excl. NUL) or -1. */
long cft_b64_encode_raw(const uint8_t *in, size_t in_len, char *out, size_t out_cap);

/* Parse a dashboard tunnel token: base64({"a": account, "s": b64 secret, "t": uuid}). */
bool cft_token_parse(const char *token, cft_token_t *out);
