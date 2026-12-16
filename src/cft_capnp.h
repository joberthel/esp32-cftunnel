/*
 * Minimal Cap'n Proto encoding for the handful of RPC messages a tunnel
 * client needs. No schema compiler, no allocations: the builder writes a
 * single segment into a caller buffer, the reader walks a framed message in
 * place (multi-segment and far pointers supported, everything bounds-checked).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define CFT_CAPB_ERR UINT32_MAX

/* ------------------------------------------------------------------ builder */

typedef struct {
    uint8_t *buf;     /* 8-byte stream header followed by the segment */
    uint32_t cap;     /* segment capacity in words */
    uint32_t used;    /* words in use */
    bool overflow;
} cft_capb_t;

void cft_capb_init(cft_capb_t *b, uint8_t *buf, size_t buf_len);

/* Allocate the root struct; returns its word index. */
uint32_t cft_capb_root(cft_capb_t *b, uint16_t data_words, uint16_t ptr_count);

/* Allocate a struct and point pointer slot `ptr_word` at it. */
uint32_t cft_capb_new_struct(cft_capb_t *b, uint32_t ptr_word, uint16_t data_words, uint16_t ptr_count);

/* Word index of pointer slot i of a struct at s with dw data words. */
static inline uint32_t cft_capb_ptr(uint32_t s, uint16_t dw, uint16_t i) { return s + dw + i; }

void cft_capb_u8(cft_capb_t *b, uint32_t s, uint32_t byte_off, uint8_t v);
void cft_capb_u16(cft_capb_t *b, uint32_t s, uint32_t byte_off, uint16_t v);
void cft_capb_u32(cft_capb_t *b, uint32_t s, uint32_t byte_off, uint32_t v);
void cft_capb_u64(cft_capb_t *b, uint32_t s, uint32_t byte_off, uint64_t v);
void cft_capb_bit(cft_capb_t *b, uint32_t s, uint32_t bit, bool v);

/* Data (raw bytes) and Text (NUL-terminated) fields. */
void cft_capb_data(cft_capb_t *b, uint32_t ptr_word, const void *data, size_t len);
void cft_capb_text(cft_capb_t *b, uint32_t ptr_word, const char *str);

/* Finish: writes the stream framing header. Returns total byte length, 0 on overflow. */
size_t cft_capb_finish(cft_capb_t *b);

/* ------------------------------------------------------------------- reader */

#define CFT_CAPR_MAX_SEGS 8

typedef struct {
    const uint8_t *data;
    uint32_t words;
} cft_capr_seg_t;

typedef struct {
    cft_capr_seg_t segs[CFT_CAPR_MAX_SEGS];
    uint32_t nsegs;
} cft_capr_msg_t;

typedef struct {
    const cft_capr_msg_t *m;
    uint32_t seg, off;
    uint16_t dw, pc;
} cft_capr_struct_t;

/*
 * Look for one complete framed message at the start of buf.
 * Returns bytes consumed (>0), 0 if more data is needed, -1 if malformed.
 */
long cft_capr_frame(const uint8_t *buf, size_t len, cft_capr_msg_t *m);

bool cft_capr_root(const cft_capr_msg_t *m, cft_capr_struct_t *out);

/* Data section reads; fields outside the (possibly older/smaller) struct read as 0. */
uint8_t cft_capr_u8(const cft_capr_struct_t *s, uint32_t byte_off);
uint16_t cft_capr_u16(const cft_capr_struct_t *s, uint32_t byte_off);
uint32_t cft_capr_u32(const cft_capr_struct_t *s, uint32_t byte_off);
uint64_t cft_capr_u64(const cft_capr_struct_t *s, uint32_t byte_off);
bool cft_capr_bit(const cft_capr_struct_t *s, uint32_t bit);

/* Pointer reads; return false for null or type mismatch. */
bool cft_capr_struct(const cft_capr_struct_t *s, uint16_t i, cft_capr_struct_t *out);
bool cft_capr_data(const cft_capr_struct_t *s, uint16_t i, const uint8_t **p, size_t *len); /* Data: exact bytes */
bool cft_capr_text(const cft_capr_struct_t *s, uint16_t i, const uint8_t **p, size_t *len); /* Text: needs and strips the NUL */
bool cft_capr_cap(const cft_capr_struct_t *s, uint16_t i, uint32_t *cap_index);
/* Element `idx` of a List(struct) at pointer slot i. */
bool cft_capr_list_struct(const cft_capr_struct_t *s, uint16_t i, uint32_t idx, cft_capr_struct_t *out, uint32_t *count);
