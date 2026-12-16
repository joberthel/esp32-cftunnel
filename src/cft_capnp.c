#include "cft_capnp.h"

#include <string.h>

/* Cap'n Proto is little-endian on the wire; be explicit so big-endian hosts work too. */
static inline void wr64(uint8_t *p, uint64_t v) {
    for (int i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static inline uint64_t rd64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--) v = (v << 8) | p[i];
    return v;
}
static inline void wr32(uint8_t *p, uint32_t v) {
    for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8 * i));
}
static inline uint32_t rd32(const uint8_t *p) {
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

/* ------------------------------------------------------------------ builder */

#define SEG(b) ((b)->buf + 8)

void cft_capb_init(cft_capb_t *b, uint8_t *buf, size_t buf_len) {
    b->buf = buf;
    b->cap = buf_len >= 8 ? (uint32_t)((buf_len - 8) / 8) : 0;
    b->used = 0;
    b->overflow = buf_len < 8;
}

static uint32_t capb_alloc(cft_capb_t *b, uint32_t words) {
    if (b->overflow || words > b->cap - b->used) {
        b->overflow = true;
        return CFT_CAPB_ERR;
    }
    uint32_t at = b->used;
    memset(SEG(b) + (size_t)at * 8, 0, (size_t)words * 8);
    b->used += words;
    return at;
}

static void set_ptr(cft_capb_t *b, uint32_t ptr_word, uint32_t target, uint32_t kind, uint32_t hi) {
    if (b->overflow || ptr_word >= b->used) return;
    int32_t off = (int32_t)target - (int32_t)(ptr_word + 1);
    uint64_t lo = ((uint32_t)off << 2) | kind;
    wr64(SEG(b) + (size_t)ptr_word * 8, (lo & 0xffffffffu) | ((uint64_t)hi << 32));
}

uint32_t cft_capb_root(cft_capb_t *b, uint16_t dw, uint16_t pc) {
    uint32_t root_ptr = capb_alloc(b, 1);
    if (root_ptr == CFT_CAPB_ERR) return CFT_CAPB_ERR;
    return cft_capb_new_struct(b, root_ptr, dw, pc);
}

uint32_t cft_capb_new_struct(cft_capb_t *b, uint32_t ptr_word, uint16_t dw, uint16_t pc) {
    uint32_t s = capb_alloc(b, (uint32_t)dw + pc);
    if (s == CFT_CAPB_ERR) return CFT_CAPB_ERR;
    set_ptr(b, ptr_word, s, 0, (uint32_t)dw | (uint32_t)pc << 16);
    return s;
}

static uint8_t *field(cft_capb_t *b, uint32_t s, uint32_t byte_off, uint32_t size) {
    if (b->overflow || s == CFT_CAPB_ERR) return NULL;
    size_t at = (size_t)s * 8 + byte_off;
    if (at + size > (size_t)b->used * 8) return NULL;
    return SEG(b) + at;
}

void cft_capb_u8(cft_capb_t *b, uint32_t s, uint32_t o, uint8_t v) {
    uint8_t *p = field(b, s, o, 1);
    if (p) *p = v;
}
void cft_capb_u16(cft_capb_t *b, uint32_t s, uint32_t o, uint16_t v) {
    uint8_t *p = field(b, s, o, 2);
    if (p) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
}
void cft_capb_u32(cft_capb_t *b, uint32_t s, uint32_t o, uint32_t v) {
    uint8_t *p = field(b, s, o, 4);
    if (p) wr32(p, v);
}
void cft_capb_u64(cft_capb_t *b, uint32_t s, uint32_t o, uint64_t v) {
    uint8_t *p = field(b, s, o, 8);
    if (p) wr64(p, v);
}
void cft_capb_bit(cft_capb_t *b, uint32_t s, uint32_t bit, bool v) {
    uint8_t *p = field(b, s, bit / 8, 1);
    if (!p) return;
    uint8_t m = (uint8_t)(1u << (bit % 8));
    *p = v ? (uint8_t)(*p | m) : (uint8_t)(*p & ~m);
}

static void byte_list(cft_capb_t *b, uint32_t ptr_word, const void *data, size_t len, size_t count) {
    if (count > 0x1fffffff) { b->overflow = true; return; }
    uint32_t at = capb_alloc(b, (uint32_t)((count + 7) / 8));
    if (at == CFT_CAPB_ERR) return;
    if (len) memcpy(SEG(b) + (size_t)at * 8, data, len);
    set_ptr(b, ptr_word, at, 1, 2u /* byte elements */ | (uint32_t)count << 3);
}

void cft_capb_data(cft_capb_t *b, uint32_t ptr_word, const void *data, size_t len) {
    byte_list(b, ptr_word, data, len, len);
}

void cft_capb_text(cft_capb_t *b, uint32_t ptr_word, const char *str) {
    size_t len = strlen(str);
    byte_list(b, ptr_word, str, len, len + 1); /* trailing NUL is part of the list */
}

size_t cft_capb_finish(cft_capb_t *b) {
    if (b->overflow) return 0;
    wr32(b->buf, 0);       /* segment count - 1 */
    wr32(b->buf + 4, b->used);
    return 8 + (size_t)b->used * 8;
}

/* ------------------------------------------------------------------- reader */

long cft_capr_frame(const uint8_t *buf, size_t len, cft_capr_msg_t *m) {
    if (len < 4) return 0;
    uint32_t n = rd32(buf) + 1;
    if (n == 0 || n > CFT_CAPR_MAX_SEGS) return -1;
    size_t hdr = 4 + 4 * (size_t)n;
    hdr = (hdr + 7) & ~(size_t)7;
    if (len < hdr) return 0;
    size_t total = hdr;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t w = rd32(buf + 4 + 4 * i);
        if (w > (64u << 20) / 8) return -1; /* sanity limit: 64 MiB */
        m->segs[i].words = w;
        total += (size_t)w * 8;
    }
    if (len < total) return 0;
    size_t at = hdr;
    for (uint32_t i = 0; i < n; i++) {
        m->segs[i].data = buf + at;
        at += (size_t)m->segs[i].words * 8;
    }
    m->nsegs = n;
    return (long)total;
}

static bool word_ok(const cft_capr_msg_t *m, uint32_t seg, uint64_t idx, uint64_t count) {
    return seg < m->nsegs && idx + count <= m->segs[seg].words;
}

static uint64_t word(const cft_capr_msg_t *m, uint32_t seg, uint32_t idx) {
    return rd64(m->segs[seg].data + (size_t)idx * 8);
}

static int32_t ptr_offset(uint64_t p) { return ((int32_t)(uint32_t)p) >> 2; }

/*
 * Follow the pointer at (seg, pw), resolving far pointers. On success *ptr is
 * the effective pointer word (tag) and (*cseg, *cstart) the content location.
 */
static bool resolve(const cft_capr_msg_t *m, uint32_t seg, uint32_t pw, uint64_t *ptr, uint32_t *cseg, uint32_t *cstart) {
    if (!word_ok(m, seg, pw, 1)) return false;
    uint64_t p = word(m, seg, pw);
    if (p == 0) return false;
    if ((p & 3) == 3) { *ptr = p; return true; } /* capability: no content */
    if ((p & 3) != 2) {
        int64_t start = (int64_t)pw + 1 + ptr_offset(p);
        if (start < 0) return false;
        *ptr = p; *cseg = seg; *cstart = (uint32_t)start;
        return true;
    }
    /* far pointer */
    bool dbl = (p >> 2) & 1;
    uint32_t pad = (uint32_t)(p >> 3) & 0x1fffffff;
    uint32_t pseg = (uint32_t)(p >> 32);
    if (!dbl) {
        if (!word_ok(m, pseg, pad, 1)) return false;
        uint64_t q = word(m, pseg, pad);
        if ((q & 3) == 2) return false;
        if ((q & 3) == 3) { *ptr = q; return true; }
        int64_t start = (int64_t)pad + 1 + ptr_offset(q);
        if (start < 0) return false;
        *ptr = q; *cseg = pseg; *cstart = (uint32_t)start;
        return true;
    }
    if (!word_ok(m, pseg, pad, 2)) return false;
    uint64_t far2 = word(m, pseg, pad), tag = word(m, pseg, pad + 1);
    if ((far2 & 3) != 2 || ((far2 >> 2) & 1)) return false;
    *ptr = tag;
    *cseg = (uint32_t)(far2 >> 32);
    *cstart = (uint32_t)(far2 >> 3) & 0x1fffffff;
    return true;
}

bool cft_capr_root(const cft_capr_msg_t *m, cft_capr_struct_t *out) {
    cft_capr_struct_t fake = {.m = m, .seg = 0, .off = 0, .dw = 0, .pc = 1};
    return cft_capr_struct(&fake, 0, out);
}

static const uint8_t *data_at(const cft_capr_struct_t *s, uint32_t byte_off, uint32_t size) {
    if (!s->m || (size_t)byte_off + size > (size_t)s->dw * 8) return NULL;
    return s->m->segs[s->seg].data + (size_t)s->off * 8 + byte_off;
}

uint8_t cft_capr_u8(const cft_capr_struct_t *s, uint32_t o) {
    const uint8_t *p = data_at(s, o, 1);
    return p ? *p : 0;
}
uint16_t cft_capr_u16(const cft_capr_struct_t *s, uint32_t o) {
    const uint8_t *p = data_at(s, o, 2);
    return p ? (uint16_t)(p[0] | p[1] << 8) : 0;
}
uint32_t cft_capr_u32(const cft_capr_struct_t *s, uint32_t o) {
    const uint8_t *p = data_at(s, o, 4);
    return p ? rd32(p) : 0;
}
uint64_t cft_capr_u64(const cft_capr_struct_t *s, uint32_t o) {
    const uint8_t *p = data_at(s, o, 8);
    return p ? rd64(p) : 0;
}
bool cft_capr_bit(const cft_capr_struct_t *s, uint32_t bit) {
    return (cft_capr_u8(s, bit / 8) >> (bit % 8)) & 1;
}

static bool ptr_slot(const cft_capr_struct_t *s, uint16_t i, uint64_t *ptr, uint32_t *cseg, uint32_t *cstart) {
    if (!s->m || i >= s->pc) return false;
    return resolve(s->m, s->seg, s->off + s->dw + i, ptr, cseg, cstart);
}

bool cft_capr_struct(const cft_capr_struct_t *s, uint16_t i, cft_capr_struct_t *out) {
    uint64_t p; uint32_t cseg = 0, cstart = 0;
    if (!ptr_slot(s, i, &p, &cseg, &cstart) || (p & 3) != 0) return false;
    uint16_t dw = (uint16_t)(p >> 32), pc = (uint16_t)(p >> 48);
    if (!word_ok(s->m, cseg, cstart, (uint64_t)dw + pc)) return false;
    *out = (cft_capr_struct_t){.m = s->m, .seg = cseg, .off = cstart, .dw = dw, .pc = pc};
    return true;
}

/* Raw byte list: exact bytes, no terminator handling (capnp Data). */
bool cft_capr_data(const cft_capr_struct_t *s, uint16_t i, const uint8_t **out, size_t *len) {
    uint64_t p; uint32_t cseg = 0, cstart = 0;
    if (!ptr_slot(s, i, &p, &cseg, &cstart) || (p & 3) != 1) return false;
    if (((p >> 32) & 7) != 2) return false; /* byte elements */
    uint32_t count = (uint32_t)(p >> 35);
    if (!word_ok(s->m, cseg, cstart, ((uint64_t)count + 7) / 8)) return false;
    *out = s->m->segs[cseg].data + (size_t)cstart * 8;
    *len = count;
    return true;
}

/* Text: the list must end in the NUL terminator; it is stripped from the result. */
bool cft_capr_text(const cft_capr_struct_t *s, uint16_t i, const uint8_t **out, size_t *len) {
    if (!cft_capr_data(s, i, out, len)) return false;
    if (*len == 0 || (*out)[*len - 1] != 0) return false;
    (*len)--;
    return true;
}

bool cft_capr_cap(const cft_capr_struct_t *s, uint16_t i, uint32_t *cap_index) {
    uint64_t p; uint32_t cseg = 0, cstart = 0;
    if (!ptr_slot(s, i, &p, &cseg, &cstart) || (p & 3) != 3 || (uint32_t)p != 3) return false;
    *cap_index = (uint32_t)(p >> 32);
    return true;
}

bool cft_capr_list_struct(const cft_capr_struct_t *s, uint16_t i, uint32_t idx, cft_capr_struct_t *out, uint32_t *count) {
    uint64_t p; uint32_t cseg = 0, cstart = 0;
    if (!ptr_slot(s, i, &p, &cseg, &cstart) || (p & 3) != 1) return false;
    if (((p >> 32) & 7) != 7) return false; /* composite */
    uint32_t total = (uint32_t)(p >> 35);
    if (!word_ok(s->m, cseg, cstart, 1 + (uint64_t)total)) return false;
    uint64_t tag = word(s->m, cseg, cstart);
    if ((tag & 3) != 0) return false; /* element tag must be a struct pointer */
    uint32_t n = (uint32_t)(tag >> 2) & 0x3fffffff;
    uint16_t dw = (uint16_t)(tag >> 32), pc = (uint16_t)(tag >> 48);
    uint32_t stride = (uint32_t)dw + pc;
    if ((uint64_t)n * stride > total) return false;
    if (count) *count = n;
    if (idx >= n) return false;
    *out = (cft_capr_struct_t){.m = s->m, .seg = cseg, .off = cstart + 1 + idx * stride, .dw = dw, .pc = pc};
    return true;
}
