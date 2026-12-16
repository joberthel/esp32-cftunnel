#include "cft_rpc.h"

#include <stdio.h>
#include <string.h>

/* Struct sizes (data words, pointer count) from the generated Go bindings. */
#define MESSAGE_DW 1
#define MESSAGE_PC 1
#define BOOTSTRAP_DW 1
#define BOOTSTRAP_PC 1
#define CALL_DW 3
#define CALL_PC 3
#define TARGET_DW 1
#define TARGET_PC 1
#define PAYLOAD_DW 0
#define PAYLOAD_PC 2
#define FINISH_DW 1
#define FINISH_PC 0
#define RETURN_DW 2
#define RETURN_PC 1
#define EXCEPTION_DW 1
#define EXCEPTION_PC 1

/* Start a Message with the given union member; returns the member struct. */
static uint32_t begin(cft_capb_t *b, uint16_t which, uint16_t dw, uint16_t pc) {
    uint32_t msg = cft_capb_root(b, MESSAGE_DW, MESSAGE_PC);
    cft_capb_u16(b, msg, 0, which);
    return cft_capb_new_struct(b, cft_capb_ptr(msg, MESSAGE_DW, 0), dw, pc);
}

size_t cft_rpc_bootstrap(uint8_t *buf, size_t len, uint32_t qid) {
    cft_capb_t b;
    cft_capb_init(&b, buf, len);
    uint32_t bs = begin(&b, CFT_MSG_BOOTSTRAP, BOOTSTRAP_DW, BOOTSTRAP_PC);
    cft_capb_u32(&b, bs, 0, qid);
    return cft_capb_finish(&b);
}

size_t cft_rpc_finish(uint8_t *buf, size_t len, uint32_t qid, bool release_result_caps) {
    cft_capb_t b;
    cft_capb_init(&b, buf, len);
    uint32_t f = begin(&b, CFT_MSG_FINISH, FINISH_DW, FINISH_PC);
    cft_capb_u32(&b, f, 0, qid);
    cft_capb_bit(&b, f, 32, !release_result_caps); /* default true, stored XOR'd */
    return cft_capb_finish(&b);
}

/* Call header up to the params struct; returns the params content pointer word. */
static uint32_t begin_call(cft_capb_t *b, uint32_t qid, uint32_t import_id, uint64_t iface, uint16_t method) {
    uint32_t c = begin(b, CFT_MSG_CALL, CALL_DW, CALL_PC);
    cft_capb_u32(b, c, 0, qid);
    cft_capb_u16(b, c, 4, method);
    cft_capb_u16(b, c, 6, 0); /* sendResultsTo = caller */
    cft_capb_u64(b, c, 8, iface);
    uint32_t target = cft_capb_new_struct(b, cft_capb_ptr(c, CALL_DW, 0), TARGET_DW, TARGET_PC);
    cft_capb_u32(b, target, 0, import_id);
    cft_capb_u16(b, target, 4, 0); /* importedCap */
    uint32_t payload = cft_capb_new_struct(b, cft_capb_ptr(c, CALL_DW, 1), PAYLOAD_DW, PAYLOAD_PC);
    return cft_capb_ptr(payload, PAYLOAD_DW, 0);
}

size_t cft_rpc_register(uint8_t *buf, size_t len, uint32_t qid, uint32_t import_id,
                        const cft_register_params_t *p) {
    cft_capb_t b;
    cft_capb_init(&b, buf, len);
    uint32_t content = begin_call(&b, qid, import_id, CFT_RPC_REGISTRATION_IFACE, CFT_RPC_METHOD_REGISTER);

    /* registerConnection$Params { auth @0, tunnelId @1, connIndex @2 :UInt8, options @3 } */
    uint32_t params = cft_capb_new_struct(&b, content, 1, 3);
    cft_capb_u8(&b, params, 0, p->conn_index);

    uint32_t auth = cft_capb_new_struct(&b, cft_capb_ptr(params, 1, 0), 0, 2); /* TunnelAuth */
    cft_capb_text(&b, cft_capb_ptr(auth, 0, 0), p->account_tag);
    cft_capb_data(&b, cft_capb_ptr(auth, 0, 1), p->tunnel_secret, p->tunnel_secret_len);

    cft_capb_data(&b, cft_capb_ptr(params, 1, 1), p->tunnel_id, 16);

    uint32_t opts = cft_capb_new_struct(&b, cft_capb_ptr(params, 1, 2), 1, 2); /* ConnectionOptions */
    cft_capb_bit(&b, opts, 0, false);                  /* replaceExisting */
    cft_capb_u8(&b, opts, 1, 0);                       /* compressionQuality */
    cft_capb_u8(&b, opts, 2, p->num_previous_attempts);
    if (p->origin_ip && p->origin_ip_len)
        cft_capb_data(&b, cft_capb_ptr(opts, 1, 1), p->origin_ip, p->origin_ip_len);

    uint32_t client = cft_capb_new_struct(&b, cft_capb_ptr(opts, 1, 0), 0, 4); /* ClientInfo */
    cft_capb_data(&b, cft_capb_ptr(client, 0, 0), p->client_id, 16);
    /* features @1: left null = empty list; the edge needs none for HTTP/2 */
    cft_capb_text(&b, cft_capb_ptr(client, 0, 2), p->version);
    cft_capb_text(&b, cft_capb_ptr(client, 0, 3), p->arch);

    return cft_capb_finish(&b);
}

size_t cft_rpc_unregister(uint8_t *buf, size_t len, uint32_t qid, uint32_t import_id) {
    cft_capb_t b;
    cft_capb_init(&b, buf, len);
    uint32_t content = begin_call(&b, qid, import_id, CFT_RPC_REGISTRATION_IFACE, CFT_RPC_METHOD_UNREGISTER);
    cft_capb_new_struct(&b, content, 0, 0); /* empty params */
    return cft_capb_finish(&b);
}

size_t cft_rpc_return_exception(uint8_t *buf, size_t len, uint32_t answer_id, const char *reason) {
    cft_capb_t b;
    cft_capb_init(&b, buf, len);
    uint32_t r = begin(&b, CFT_MSG_RETURN, RETURN_DW, RETURN_PC);
    cft_capb_u32(&b, r, 0, answer_id);
    cft_capb_u16(&b, r, 6, 1); /* exception */
    uint32_t e = cft_capb_new_struct(&b, cft_capb_ptr(r, RETURN_DW, 0), EXCEPTION_DW, EXCEPTION_PC);
    cft_capb_u16(&b, e, 4, 3); /* type = unimplemented */
    cft_capb_text(&b, cft_capb_ptr(e, EXCEPTION_DW, 0), reason);
    return cft_capb_finish(&b);
}

/* ------------------------------------------------------------------ parsing */

static void copy_text(const cft_capr_struct_t *s, uint16_t i, char *dst, size_t cap) {
    const uint8_t *p;
    size_t n;
    dst[0] = 0;
    if (!cft_capr_text(s, i, &p, &n)) return;
    if (n >= cap) n = cap - 1;
    memcpy(dst, p, n);
    dst[n] = 0;
}

bool cft_rpc_parse(const cft_capr_msg_t *m, cft_rpc_msg_t *out) {
    memset(out, 0, sizeof(*out));
    cft_capr_struct_t msg, body;
    if (!cft_capr_root(m, &msg)) return false;
    out->which = cft_capr_u16(&msg, 0);
    bool has_body = cft_capr_struct(&msg, 0, &body);

    switch (out->which) {
    case CFT_MSG_RETURN: {
        if (!has_body) return false;
        out->id = cft_capr_u32(&body, 0);
        uint16_t which = cft_capr_u16(&body, 6);
        if (which == 0) {
            if (cft_capr_struct(&body, 0, &out->root_payload))
                out->has_content = cft_capr_struct(&out->root_payload, 0, &out->content);
        } else if (which == 1) {
            cft_capr_struct_t ex;
            out->is_exception = true;
            if (cft_capr_struct(&body, 0, &ex)) copy_text(&ex, 0, out->reason, sizeof(out->reason));
        } else {
            out->is_exception = true;
            strcpy(out->reason, "unsupported return variant");
        }
        return true;
    }
    case CFT_MSG_ABORT:
        if (has_body) copy_text(&body, 0, out->reason, sizeof(out->reason));
        return true;
    case CFT_MSG_CALL:
    case CFT_MSG_BOOTSTRAP:
        if (has_body) out->id = cft_capr_u32(&body, 0);
        return true;
    default:
        return true;
    }
}

bool cft_rpc_bootstrap_cap(const cft_rpc_msg_t *msg, uint32_t *import_id) {
    uint32_t idx;
    cft_capr_struct_t desc;
    if (msg->which != CFT_MSG_RETURN || msg->is_exception) return false;
    if (!cft_capr_cap(&msg->root_payload, 0, &idx)) return false;
    if (!cft_capr_list_struct(&msg->root_payload, 1, idx, &desc, NULL)) return false;
    uint16_t which = cft_capr_u16(&desc, 0);
    if (which != 1 /* senderHosted */ && which != 2 /* senderPromise */) return false;
    *import_id = cft_capr_u32(&desc, 4);
    return true;
}

bool cft_rpc_register_result(const cft_rpc_msg_t *msg, cft_register_result_t *out) {
    memset(out, 0, sizeof(*out));
    if (msg->is_exception) {
        snprintf(out->cause, sizeof(out->cause), "rpc exception: %.140s", msg->reason);
        out->should_retry = true;
        return true;
    }
    cft_capr_struct_t resp, inner;
    /* registerConnection$Results { result @0 :ConnectionResponse } */
    if (!msg->has_content || !cft_capr_struct(&msg->content, 0, &resp)) return false;
    uint16_t which = cft_capr_u16(&resp, 0);
    if (!cft_capr_struct(&resp, 0, &inner)) return false;
    if (which == 1) { /* connectionDetails */
        const uint8_t *p;
        size_t n;
        out->ok = true;
        if (cft_capr_data(&inner, 0, &p, &n) && n == 16) memcpy(out->conn_uuid, p, 16);
        copy_text(&inner, 1, out->location, sizeof(out->location));
        out->remotely_managed = cft_capr_bit(&inner, 0);
    } else { /* error */
        copy_text(&inner, 0, out->cause, sizeof(out->cause));
        out->retry_after_ns = (int64_t)cft_capr_u64(&inner, 0);
        if (out->retry_after_ns < 0) out->retry_after_ns = 0;
        out->should_retry = cft_capr_bit(&inner, 64);
    }
    return true;
}
