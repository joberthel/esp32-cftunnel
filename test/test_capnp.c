/*
 * Cross-check against cloudflared's Go bindings (see test/verify_go/):
 *   cft_test encode <dir>     write our RPC messages as files
 *   cft_test decode <file> [uuidhex]  parse a Return written by Go and print it (exit 1 if the uuid differs)
 *   cft_test unit             self-contained checks
 */
#include "check.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cft_capnp.h"
#include "cft_nvs.h"
#include "cft_rpc.h"
#include "cft_token.h"

static void write_file(const char *dir, const char *name, const uint8_t *buf, size_t len) {
    char path[512];
    snprintf(path, sizeof(path), "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    CHECK(f && len);
    fwrite(buf, 1, len, f);
    fclose(f);
}

static int encode(const char *dir) {
    uint8_t buf[1024];
    static const uint8_t tid[16] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x47, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00};
    static const uint8_t cid[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
    uint8_t secret[32];
    memcpy(secret, "0123456789abcdef0123456789abcdef", sizeof(secret)); /* exactly 32 bytes, no terminator */
    static const uint8_t ip[4] = {192, 168, 1, 50};
    cft_register_params_t p = {
        .account_tag = "acc0123456789",
        .tunnel_secret = secret, .tunnel_secret_len = sizeof(secret),
        .tunnel_id = tid, .client_id = cid,
        .version = "2026.12.0", .arch = "esp32",
        .origin_ip = ip, .origin_ip_len = 4,
        .conn_index = 2, .num_previous_attempts = 3,
    };
    write_file(dir, "bootstrap.bin", buf, cft_rpc_bootstrap(buf, sizeof(buf), 0));
    write_file(dir, "finish.bin", buf, cft_rpc_finish(buf, sizeof(buf), 0, false));
    write_file(dir, "register.bin", buf, cft_rpc_register(buf, sizeof(buf), 1, 7, &p));
    write_file(dir, "unregister.bin", buf, cft_rpc_unregister(buf, sizeof(buf), 2, 7));
    write_file(dir, "exception.bin", buf, cft_rpc_return_exception(buf, sizeof(buf), 5, "nope"));
    puts("encoded");
    return 0;
}

static void hex(const uint8_t *p, size_t n, char *out) {
    for (size_t i = 0; i < n; i++) snprintf(out + 2 * i, 3, "%02x", p[i]);
}

static int decode(const char *file, const char *expect_uuid) {
    FILE *f = fopen(file, "rb");
    if (!f) return 1;
    static uint8_t buf[65536];
    size_t len = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    cft_capr_msg_t m;
    long n = cft_capr_frame(buf, len, &m);
    if (n <= 0) {
        printf("frame error %ld\n", n);
        return 1;
    }
    cft_rpc_msg_t msg;
    if (!cft_rpc_parse(&m, &msg)) {
        puts("parse error");
        return 1;
    }
    printf("which=%u id=%u exception=%d reason=%s segments=%u\n", msg.which, msg.id, msg.is_exception, msg.reason, m.nsegs);
    uint32_t imp;
    if (cft_rpc_bootstrap_cap(&msg, &imp)) printf("bootstrap cap import=%u\n", imp);
    cft_register_result_t r;
    if (!msg.is_exception && msg.has_content && cft_rpc_register_result(&msg, &r)) {
        char uuid[33];
        hex(r.conn_uuid, 16, uuid);
        printf("register ok=%d location=%s remote=%d cause=%s retry=%d after=%lld uuid=%s\n", r.ok, r.location,
               r.remotely_managed, r.cause, r.should_retry, (long long)r.retry_after_ns, uuid);
        if (expect_uuid && strcmp(expect_uuid, uuid) != 0) {
            printf("UUID MISMATCH: expected %s\n", expect_uuid);
            return 1;
        }
    }
    return 0;
}

/* Build a registerConnection Return with the given uuid and location (layouts as in tunnelrpc.capnp.go). */
static size_t build_register_ok(uint8_t *buf, size_t cap, const uint8_t uuid[16], const char *loc, bool nul_terminate_loc) {
    cft_capb_t b;
    cft_capb_init(&b, buf, cap);
    uint32_t msg = cft_capb_root(&b, 1, 1);
    cft_capb_u16(&b, msg, 0, CFT_MSG_RETURN);
    uint32_t ret = cft_capb_new_struct(&b, cft_capb_ptr(msg, 1, 0), 2, 1);
    cft_capb_u32(&b, ret, 0, 1);
    cft_capb_u16(&b, ret, 6, 0); /* results */
    uint32_t pl = cft_capb_new_struct(&b, cft_capb_ptr(ret, 2, 0), 0, 2);
    uint32_t results = cft_capb_new_struct(&b, cft_capb_ptr(pl, 0, 0), 0, 1); /* registerConnection$Results */
    uint32_t resp = cft_capb_new_struct(&b, cft_capb_ptr(results, 0, 0), 1, 1); /* ConnectionResponse */
    cft_capb_u16(&b, resp, 0, 1);                                       /* connectionDetails */
    uint32_t det = cft_capb_new_struct(&b, cft_capb_ptr(resp, 1, 0), 1, 2);
    cft_capb_data(&b, cft_capb_ptr(det, 1, 0), uuid, 16);
    if (nul_terminate_loc) cft_capb_text(&b, cft_capb_ptr(det, 1, 1), loc);
    else cft_capb_data(&b, cft_capb_ptr(det, 1, 1), loc, strlen(loc)); /* malformed Text: no NUL */
    cft_capb_bit(&b, det, 0, true);
    return cft_capb_finish(&b);
}

static void check_uuid_roundtrip(const uint8_t uuid[16], const char *loc) {
    uint8_t buf[512];
    cft_capr_msg_t m;
    cft_rpc_msg_t msg;
    cft_register_result_t r;
    size_t len = build_register_ok(buf, sizeof(buf), uuid, loc, true);
    CHECK(len && cft_capr_frame(buf, len, &m) == (long)len);
    CHECK(cft_rpc_parse(&m, &msg) && cft_rpc_register_result(&msg, &r));
    CHECK(r.ok && memcmp(r.conn_uuid, uuid, 16) == 0 && strcmp(r.location, loc) == 0 && r.remotely_managed);
}

static void wr32_le(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static void wr64_le(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static bool parse_token_json(const char *json, cft_token_t *out) {
    char tok[512];
    long n = cft_b64_encode_raw((const uint8_t *)json, strlen(json), tok, sizeof(tok));
    CHECK(n >= 0);
    return cft_token_parse(tok, out);
}

static int unit(void) {
    /* base64 round trip */
    char enc[64];
    uint8_t dec[64];
    CHECK(cft_b64_encode_raw((const uint8_t *)"Content-Type", 12, enc, sizeof(enc)) == 16);
    CHECK(strcmp(enc, "Q29udGVudC1UeXBl") == 0);
    CHECK(cft_b64_decode("aGk", 3, dec, sizeof(dec)) == 2 && memcmp(dec, "hi", 2) == 0);

    /* token: base64({"a":"abc","s":"c2VjcmV0","t":"6f2f1c2e-..."}) */
    const char *json = "{\"a\":\"abc123\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e5f\",\"s\":\"c2VjcmV0c2VjcmV0\"}";
    char tok[256];
    cft_b64_encode_raw((const uint8_t *)json, strlen(json), tok, sizeof(tok));
    cft_token_t t;
    CHECK(cft_token_parse(tok, &t));
    CHECK(strcmp(t.account_tag, "abc123") == 0);
    CHECK(t.secret_len == 12 && memcmp(t.secret, "secretsecret", 12) == 0);
    CHECK(t.tunnel_id[0] == 0x6f && t.tunnel_id[15] == 0x5f);
    CHECK(!cft_token_parse("not a token", &t));

    /* F13: partial parse failure (valid "a" and "s", invalid "t") zeroizes out->secret */
    {
        const char *bad_json = "{\"a\":\"abc123\",\"s\":\"c2VjcmV0c2VjcmV0\",\"t\":\"not-a-uuid\"}";
        char bad_tok[256];
        cft_b64_encode_raw((const uint8_t *)bad_json, strlen(bad_json), bad_tok, sizeof(bad_tok));
        memset(&t, 0xaa, sizeof(t));
        CHECK(!cft_token_parse(bad_tok, &t));
        uint8_t zeros[sizeof(t.secret)] = {0};
        CHECK(memcmp(t.secret, zeros, sizeof(t.secret)) == 0);
        CHECK(t.secret_len == 0 && t.account_tag[0] == 0);
    }

    /* F8: NULL guards on cft_token_parse */
    CHECK(!cft_token_parse(NULL, &t));
    CHECK(!cft_token_parse(tok, NULL));
    CHECK(!cft_token_parse(NULL, NULL));

    /* builder overflow is reported, not written past the buffer */
    uint8_t small[24];
    CHECK(cft_rpc_bootstrap(small, sizeof(small), 0) == 0);

    /* truncated frames ask for more data */
    uint8_t buf[256];
    size_t len = cft_rpc_bootstrap(buf, sizeof(buf), 0);
    cft_capr_msg_t m;
    CHECK(cft_capr_frame(buf, len - 1, &m) == 0);
    CHECK(cft_capr_frame(buf, len, &m) == (long)len);

    /* Data keeps every byte (including trailing 0x00 bytes, unlike Text which strips a NUL terminator) */
    static const uint8_t uuid_zero_tail[16] = {0xab, 0xcd, 0xef, 1, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 1, 0x23, 0x45, 0x67, 0x00};
    static const uint8_t uuid_zeros[16] = {0};
    static const uint8_t uuid_two_zeros[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 0, 0};
    check_uuid_roundtrip(uuid_zero_tail, "fra08");
    check_uuid_roundtrip(uuid_zeros, "fra08");
    check_uuid_roundtrip(uuid_two_zeros, "ams01");
    check_uuid_roundtrip(uuid_zero_tail, ""); /* empty Text is just the NUL */

    /* cft_capr_data returns exact bytes; cft_capr_text requires and strips the NUL */
    {
        uint8_t mb[512];
        cft_capr_msg_t mm;
        cft_rpc_msg_t rm;
        cft_capr_struct_t resp, det;
        const uint8_t *p;
        size_t n;
        size_t ml = build_register_ok(mb, sizeof(mb), uuid_zero_tail, "fra08", true);
        CHECK(cft_capr_frame(mb, ml, &mm) == (long)ml && cft_rpc_parse(&mm, &rm));
        CHECK(cft_capr_struct(&rm.content, 0, &resp) && cft_capr_struct(&resp, 0, &det));
        CHECK(cft_capr_data(&det, 0, &p, &n) && n == 16 && p[15] == 0x00);
        CHECK(cft_capr_text(&det, 0, &p, &n) && n == 15); /* as Text the last 0x00 is the terminator: why uuid must be read as Data */
        CHECK(cft_capr_data(&det, 1, &p, &n) && n == 6 && p[5] == 0); /* "fra08\0" */
        CHECK(cft_capr_text(&det, 1, &p, &n) && n == 5 && memcmp(p, "fra08", 5) == 0);
        /* Text without terminator is malformed: the location reads as empty */
        cft_register_result_t rr;
        ml = build_register_ok(mb, sizeof(mb), uuid_zero_tail, "fra08", false);
        CHECK(cft_capr_frame(mb, ml, &mm) == (long)ml && cft_rpc_parse(&mm, &rm) && cft_rpc_register_result(&rm, &rr));
        CHECK(rr.location[0] == 0 && memcmp(rr.conn_uuid, uuid_zero_tail, 16) == 0);
    }

    /* Cap'n Proto multi-segment: 2-segment message with single-far pointer (dbl == 0) */
    {
        uint8_t msg[16 + 2 * 8 + 4 * 8];
        memset(msg, 0, sizeof(msg));
        wr32_le(msg + 0, 1); /* 2 segments */
        wr32_le(msg + 4, 2); /* seg 0: 2 words */
        wr32_le(msg + 8, 4); /* seg 1: 4 words */
        /* seg 0 word 0: root struct (off=0, dw=0, pc=1) -> seg 0 word 1 */
        wr64_le(msg + 16 + 0, (1ULL << 48));
        /* seg 0 word 1: single-far pointer (kind=2, dbl=0, pad=0, pseg=1) */
        wr64_le(msg + 16 + 8, 2ULL | (1ULL << 32));
        /* seg 1 word 0 (landing pad): struct pointer (off=0, dw=1, pc=1) -> seg 1 word 1 */
        wr64_le(msg + 32 + 0, (1ULL << 32) | (1ULL << 48));
        /* seg 1 word 1: data u32 = 0x12345678 */
        wr32_le(msg + 32 + 8, 0x12345678u);
        /* seg 1 word 2: Text list pointer (kind=1, off=0, elem=2 byte, count=5 "far!\0") */
        wr64_le(msg + 32 + 16, 1ULL | ((2ULL | (5ULL << 3)) << 32));
        memcpy(msg + 32 + 24, "far!", 5);

        cft_capr_msg_t mm;
        cft_capr_struct_t root, inner;
        const uint8_t *tp;
        size_t tl;
        CHECK(cft_capr_frame(msg, sizeof(msg), &mm) == (long)sizeof(msg));
        CHECK(mm.nsegs == 2);
        CHECK(cft_capr_root(&mm, &root));
        CHECK(cft_capr_struct(&root, 0, &inner));
        CHECK(cft_capr_u32(&inner, 0) == 0x12345678u);
        CHECK(cft_capr_text(&inner, 0, &tp, &tl) && tl == 4 && memcmp(tp, "far!", 4) == 0);
    }

    /* Cap'n Proto multi-segment: 3-segment message with double-far pointer (dbl == 1) */
    {
        uint8_t msg[16 + 2 * 8 + 3 * 8 + 2 * 8];
        memset(msg, 0, sizeof(msg));
        wr32_le(msg + 0, 2);  /* 3 segments */
        wr32_le(msg + 4, 2);  /* seg 0: 2 words */
        wr32_le(msg + 8, 3);  /* seg 1: 3 words */
        wr32_le(msg + 12, 2); /* seg 2: 2 words */
        /* seg 0 word 0: root struct (off=0, dw=0, pc=1) -> seg 0 word 1 */
        wr64_le(msg + 16 + 0, (1ULL << 48));
        /* seg 0 word 1: double-far pointer (kind=2, dbl=1, pad=1, pseg=1) */
        wr64_le(msg + 16 + 8, ((1ULL << 3) | (1ULL << 2) | 2ULL) | (1ULL << 32));
        /* seg 1 word 1 (far2): single-far pointer to seg 2 word 1 (kind=2, dbl=0, off=1, pseg=2) */
        wr64_le(msg + 32 + 8, ((1ULL << 3) | 2ULL) | (2ULL << 32));
        /* seg 1 word 2 (tag): struct pointer (kind=0, dw=1, pc=0) */
        wr64_le(msg + 32 + 16, (1ULL << 32));
        /* seg 2 word 1: content data */
        wr32_le(msg + 56 + 8, 0xdeadbeefu);
        wr32_le(msg + 56 + 12, 0xcafebabeu);

        cft_capr_msg_t mm;
        cft_capr_struct_t root, inner;
        CHECK(cft_capr_frame(msg, sizeof(msg), &mm) == (long)sizeof(msg));
        CHECK(mm.nsegs == 3);
        CHECK(cft_capr_root(&mm, &root));
        CHECK(cft_capr_struct(&root, 0, &inner));
        CHECK(cft_capr_u32(&inner, 0) == 0xdeadbeefu);
        CHECK(cft_capr_u32(&inner, 4) == 0xcafebabeu);
    }

    /* cft_capr_cap() and cft_capr_list_struct() (valid + out-of-range) */
    {
        uint8_t msg[8 + 6 * 8];
        memset(msg, 0, sizeof(msg));
        wr32_le(msg + 0, 0); /* 1 segment */
        wr32_le(msg + 4, 6); /* 6 words */
        /* word 0: root struct (off=0, dw=0, pc=2) -> words 1..2 */
        wr64_le(msg + 8 + 0, (2ULL << 48));
        /* word 1 (slot 0): capability pointer (kind=3, lo=3, cap_index=42) */
        wr64_le(msg + 8 + 8, 3ULL | (42ULL << 32));
        /* word 2 (slot 1): composite list (kind=1, off=0 -> word 3, elem=7, total=2 words) */
        wr64_le(msg + 8 + 16, 1ULL | ((7ULL | (2ULL << 3)) << 32));
        /* word 3 (tag): struct tag (kind=0, count=2, dw=1, pc=0) */
        wr64_le(msg + 8 + 24, (2ULL << 2) | (1ULL << 32));
        /* words 4..5: elements 0 and 1 */
        wr32_le(msg + 8 + 32, 111u);
        wr32_le(msg + 8 + 40, 222u);

        cft_capr_msg_t mm;
        cft_capr_struct_t root, elem;
        uint32_t cap_idx = 0, cnt = 0;
        CHECK(cft_capr_frame(msg, sizeof(msg), &mm) == (long)sizeof(msg));
        CHECK(cft_capr_root(&mm, &root));
        CHECK(cft_capr_cap(&root, 0, &cap_idx) && cap_idx == 42u);
        CHECK(!cft_capr_cap(&root, 1, &cap_idx));
        CHECK(cft_capr_list_struct(&root, 1, 0, &elem, &cnt) && cnt == 2u && cft_capr_u32(&elem, 0) == 111u);
        CHECK(cft_capr_list_struct(&root, 1, 1, &elem, &cnt) && cnt == 2u && cft_capr_u32(&elem, 0) == 222u);
        CHECK(!cft_capr_list_struct(&root, 1, 2, &elem, &cnt));
    }

    /* Cap'n Proto malformed-input tests */
    {
        cft_capr_msg_t mm;
        cft_capr_struct_t root, elem;
        uint8_t bad[64];

        /* rd32(buf) == 0xffffffff -> n == 0 -> -1 */
        memset(bad, 0, sizeof(bad));
        wr32_le(bad, 0xffffffffu);
        CHECK(cft_capr_frame(bad, 8, &mm) == -1);

        /* n > CFT_CAPR_MAX_SEGS -> -1 */
        memset(bad, 0, sizeof(bad));
        wr32_le(bad, CFT_CAPR_MAX_SEGS);
        CHECK(cft_capr_frame(bad, sizeof(bad), &mm) == -1);

        /* segment word count > 64 MiB -> -1 */
        memset(bad, 0, sizeof(bad));
        wr32_le(bad, 0);
        wr32_le(bad + 4, (64u << 20) / 8 + 1);
        CHECK(cft_capr_frame(bad, 8, &mm) == -1);

        /* cft_capb_init with buf_len < 8 -> cft_capb_finish() == 0 */
        cft_capb_t b;
        cft_capb_init(&b, bad, 7);
        CHECK(cft_capb_finish(&b) == 0);
        cft_capb_init(&b, bad, 0);
        CHECK(cft_capb_finish(&b) == 0);

        /* negative pointer offset (start < 0) -> false */
        memset(bad, 0, sizeof(bad));
        wr32_le(bad + 0, 0);
        wr32_le(bad + 4, 1);
        /* root ptr at pw=0 with off=-2 -> start = 0 + 1 + (-2) = -1 */
        wr64_le(bad + 8, (uint64_t)((uint32_t)(-2) << 2) | (1ULL << 32));
        CHECK(cft_capr_frame(bad, 16, &mm) == 16);
        CHECK(!cft_capr_root(&mm, &root));

        /* out-of-bounds dw + pc -> false */
        memset(bad, 0, sizeof(bad));
        wr32_le(bad + 0, 0);
        wr32_le(bad + 4, 2); /* only 1 word after root ptr */
        wr64_le(bad + 8, (2ULL << 32) | (1ULL << 48)); /* dw=2, pc=1 -> needs 3 words */
        CHECK(cft_capr_frame(bad, 24, &mm) == 24);
        CHECK(!cft_capr_root(&mm, &root));

        /* composite list n * stride > total -> false */
        memset(bad, 0, sizeof(bad));
        wr32_le(bad + 0, 0);
        wr32_le(bad + 4, 5);
        wr64_le(bad + 8 + 0, (1ULL << 48));                       /* root: dw=0, pc=1 */
        wr64_le(bad + 8 + 8, 1ULL | ((7ULL | (2ULL << 3)) << 32)); /* list: total=2 words */
        wr64_le(bad + 8 + 16, (3ULL << 2) | (1ULL << 32));         /* tag: n=3, dw=1, pc=0 -> 3*1 > 2 */
        CHECK(cft_capr_frame(bad, 8 + 5 * 8, &mm) == 8 + 5 * 8);
        CHECK(cft_capr_root(&mm, &root));
        CHECK(!cft_capr_list_struct(&root, 0, 0, &elem, NULL));
    }

    /* Expanded base64 & cft_token_parse() tests */
    {
        /* URL-safe base64 ('-' and '_'), '=' padding, whitespace, overflow, invalid char */
        static const uint8_t url_expect[3] = {0xfb, 0xff, 0xfe};
        CHECK(cft_b64_decode("-__-", 4, dec, sizeof(dec)) == 3 && memcmp(dec, url_expect, 3) == 0);
        CHECK(cft_b64_decode("aGk=", 4, dec, sizeof(dec)) == 2 && memcmp(dec, "hi", 2) == 0);
        CHECK(cft_b64_decode("YQ==", 4, dec, sizeof(dec)) == 1 && dec[0] == 'a');
        CHECK(cft_b64_decode(" a G \n k = ", 10, dec, sizeof(dec)) == 2 && memcmp(dec, "hi", 2) == 0);
        CHECK(cft_b64_decode("aGk=", 4, dec, 1) == -1);
        CHECK(cft_b64_decode("aG!k", 4, dec, sizeof(dec)) == -1);
        CHECK(cft_b64_encode_raw((const uint8_t *)"hi", 2, enc, 3) == -1);

        /* empty token */
        CHECK(!cft_token_parse("", &t));

        /* missing "a", "s", or "t" */
        CHECK(!parse_token_json("{\"s\":\"c2VjcmV0\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e5f\"}", &t));
        CHECK(!parse_token_json("{\"a\":\"abc\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e5f\"}", &t));
        CHECK(!parse_token_json("{\"a\":\"abc\",\"s\":\"c2VjcmV0\"}", &t));

        /* account_tag >= 64 bytes */
        char long_json[256];
        char long_a[65];
        memset(long_a, 'a', 64);
        long_a[64] = 0;
        snprintf(long_json, sizeof(long_json),
                 "{\"a\":\"%s\",\"s\":\"c2VjcmV0\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e5f\"}", long_a);
        CHECK(!parse_token_json(long_json, &t));

        /* malformed UUID: bad hex, too short, too long, odd nibbles */
        CHECK(!parse_token_json("{\"a\":\"abc\",\"s\":\"c2VjcmV0\",\"t\":\"6f2f1c2g-1d3b-4a5c-9e7f-0a1b2c3d4e5f\"}", &t));
        CHECK(!parse_token_json("{\"a\":\"abc\",\"s\":\"c2VjcmV0\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e\"}", &t));
        CHECK(!parse_token_json("{\"a\":\"abc\",\"s\":\"c2VjcmV0\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e5f00\"}", &t));
        CHECK(!parse_token_json("{\"a\":\"abc\",\"s\":\"c2VjcmV0\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e5\"}", &t));
        CHECK(!parse_token_json("{\"a\":\"abc\",\"s\":\"c2VjcmV0\",\"t\":\"6f2f1c2e-1d3b-4a5c-9e7f-0a1b2c3d4e5fa\"}", &t));
    }

    /* cft_nvs host stubs */
    {
        uint8_t id[16];
        char tok[64];
        tok[0] = 'x';
        CHECK(cft_nvs_connector_id(id) == -1);
        CHECK(cft_nvs_load_token(tok, sizeof(tok)) == -1);
        CHECK(tok[0] == '\0');
        CHECK(cft_nvs_load_token(NULL, 0) == -1);
        CHECK(cft_nvs_save_token("tok") == -1);
        CHECK(cft_nvs_save_token("") == -1);
        CHECK(cft_nvs_clear_token() == -1);
    }

    puts("unit ok");
    return 0;
}

int main(int argc, char **argv) {
    if (argc >= 3 && strcmp(argv[1], "encode") == 0) return encode(argv[2]);
    if (argc >= 3 && strcmp(argv[1], "decode") == 0) return decode(argv[2], argc >= 4 ? argv[3] : NULL);
    return unit();
}
