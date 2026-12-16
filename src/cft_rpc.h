/*
 * The slice of Cap'n Proto RPC that cloudflared's control stream uses:
 * Bootstrap -> RegistrationServer.registerConnection / unregisterConnection.
 * Field offsets taken from the generated code of rpc.capnp and
 * cloudflared's tunnelrpc.capnp.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cft_capnp.h"

#define CFT_RPC_REGISTRATION_IFACE 0xf71695ec7fe85497ULL
#define CFT_RPC_METHOD_REGISTER 0
#define CFT_RPC_METHOD_UNREGISTER 1

/* rpc.capnp Message union discriminants */
enum {
    CFT_MSG_UNIMPLEMENTED = 0,
    CFT_MSG_ABORT = 1,
    CFT_MSG_CALL = 2,
    CFT_MSG_RETURN = 3,
    CFT_MSG_FINISH = 4,
    CFT_MSG_RESOLVE = 5,
    CFT_MSG_RELEASE = 6,
    CFT_MSG_BOOTSTRAP = 8,
};

typedef struct {
    const char *account_tag;
    const uint8_t *tunnel_secret;
    size_t tunnel_secret_len;
    const uint8_t *tunnel_id; /* 16 bytes */
    const uint8_t *client_id; /* 16 bytes, "connector id" */
    const char *version;
    const char *arch;
    const uint8_t *origin_ip; /* 4 or 16 bytes, may be NULL */
    size_t origin_ip_len;
    uint8_t conn_index;
    uint8_t num_previous_attempts;
} cft_register_params_t;

/* Builders: each returns the framed message length in buf, 0 on overflow. */
size_t cft_rpc_bootstrap(uint8_t *buf, size_t len, uint32_t question_id);
size_t cft_rpc_finish(uint8_t *buf, size_t len, uint32_t question_id, bool release_result_caps);
size_t cft_rpc_register(uint8_t *buf, size_t len, uint32_t question_id, uint32_t import_id,
                        const cft_register_params_t *p);
size_t cft_rpc_unregister(uint8_t *buf, size_t len, uint32_t question_id, uint32_t import_id);
size_t cft_rpc_return_exception(uint8_t *buf, size_t len, uint32_t answer_id, const char *reason);

/* Parsed view of one incoming message. */
typedef struct {
    uint16_t which;      /* CFT_MSG_* */
    uint32_t id;         /* answerId for Return, questionId for Call/Bootstrap */
    bool is_exception;   /* Return carried an exception */
    char reason[160];    /* exception / abort reason */
    cft_capr_struct_t content; /* Return results content (if a struct) */
    bool has_content;
    cft_capr_struct_t root_payload; /* Return results Payload */
} cft_rpc_msg_t;

bool cft_rpc_parse(const cft_capr_msg_t *m, cft_rpc_msg_t *out);

/* From a bootstrap Return: the export id of the capability in the results. */
bool cft_rpc_bootstrap_cap(const cft_rpc_msg_t *msg, uint32_t *import_id);

typedef struct {
    bool ok;
    /* ok == true */
    uint8_t conn_uuid[16];
    char location[32];
    bool remotely_managed;
    /* ok == false */
    char cause[160];
    int64_t retry_after_ns;
    bool should_retry;
} cft_register_result_t;

bool cft_rpc_register_result(const cft_rpc_msg_t *msg, cft_register_result_t *out);
