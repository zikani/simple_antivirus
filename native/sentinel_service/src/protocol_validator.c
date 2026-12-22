#include "sentinel_protocol.h"

#include <ctype.h>
#include <string.h>

static int has_valid_bounded_id(const char* buf, size_t max_len) {
    size_t i = 0u;
    size_t len = 0u;

    if (buf == NULL || max_len == 0u) {
        return 0;
    }

    for (i = 0u; i < max_len; ++i) {
        unsigned char ch = (unsigned char)buf[i];
        if (ch == '\0') {
            len = i;
            break;
        }
        if (!(isalnum(ch) || ch == '_' || ch == '.' || ch == ':' || ch == '-')) {
            return 0;
        }
    }

    if (i == max_len || len == 0u) {
        return 0;
    }
    return 1;
}

#define SENTINEL_EVENT_FLAGS_MASK 0x1FFu

static int has_valid_bounded_cstr(const char* buf, size_t max_len, int allow_empty) {
    size_t i = 0u;

    if (buf == NULL || max_len == 0u) {
        return 0;
    }

    for (i = 0u; i < max_len; ++i) {
        unsigned char ch = (unsigned char)buf[i];
        if (ch == '\0') {
            return allow_empty ? 1 : (i > 0u);
        }
        if (ch < 0x20u || ch == 0x7Fu) {
            return 0;
        }
    }
    return 0;
}

static int is_valid_message_type(uint32_t message_type) {
    return message_type >= SENTINEL_MSG_FILE_EVENT &&
           message_type <= SENTINEL_MSG_SURFACE_STATUS_REPORT;
}

static int is_valid_status_code(uint32_t status_code) {
    return status_code <= SENTINEL_STATUS_DISCONNECTED;
}

SentinelStatusCode sentinel_validate_header(const SentinelMessageHeader* header) {
    if (header == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (header->magic != SENTINEL_PROTO_MAGIC) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (header->protocol_version != SENTINEL_PROTO_VERSION) {
        return SENTINEL_STATUS_INVALID_VERSION;
    }
    if (!is_valid_message_type(header->message_type)) {
        return SENTINEL_STATUS_INVALID_TYPE;
    }
    if (header->payload_length > SENTINEL_MAX_PAYLOAD_BYTES) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }
    if ((header->flags & ~SENTINEL_EVENT_FLAGS_MASK) != 0u) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (!is_valid_status_code(header->status_code)) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (header->timestamp_utc_ns == 0u) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (!has_valid_bounded_id(header->request_id, SENTINEL_MAX_ID_CHARS)) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (!has_valid_bounded_id(header->correlation_id, SENTINEL_MAX_ID_CHARS)) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    return SENTINEL_STATUS_OK;
}

SentinelStatusCode sentinel_validate_message(const SentinelIpcMessage* msg) {
    SentinelStatusCode status;

    if (msg == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }

    status = sentinel_validate_header(&msg->header);
    if (status != SENTINEL_STATUS_OK) {
        return status;
    }

    if (msg->has_file_identity > 1u || msg->reserved != 0u) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }

    if (msg->has_file_identity == 1u) {
        if (!has_valid_bounded_cstr(msg->file_identity.path, SENTINEL_MAX_PATH_CHARS, 0)) {
            return SENTINEL_STATUS_MALFORMED_PAYLOAD;
        }
        if (!has_valid_bounded_id(msg->file_identity.file_id, SENTINEL_MAX_FILE_ID_CHARS)) {
            return SENTINEL_STATUS_MALFORMED_PAYLOAD;
        }
        if (msg->file_identity.is_reparse_point > 1u || msg->file_identity.is_ads > 1u) {
            return SENTINEL_STATUS_MALFORMED_PAYLOAD;
        }
    } else if (msg->header.message_type == SENTINEL_MSG_FILE_EVENT ||
               msg->header.message_type == SENTINEL_MSG_MOCK_EVENT ||
               msg->header.message_type == SENTINEL_MSG_POLICY_QUERY) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }

    if (msg->header.message_type == SENTINEL_MSG_PROCESS_EVENT &&
        msg->header.payload_length == 0u) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }

    if (msg->header.message_type == SENTINEL_MSG_VERDICT_UPDATE &&
        msg->header.payload_length != (uint32_t)sizeof(SentinelKernelVerdictUpdate)) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }

    if (msg->header.message_type == SENTINEL_MSG_POLICY_SNAPSHOT_PUSH &&
        msg->header.payload_length != (uint32_t)sizeof(SentinelPolicySnapshot)) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }

    if (msg->header.message_type == SENTINEL_MSG_SURFACE_POLICY_UPDATE &&
        msg->header.payload_length != (uint32_t)sizeof(SentinelSurfacePolicyCommand)) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }

    if (msg->header.message_type == SENTINEL_MSG_SURFACE_STATUS_REPORT &&
        msg->header.payload_length != (uint32_t)sizeof(SentinelSurfaceStatus)) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }

    if ((msg->header.message_type == SENTINEL_MSG_HEALTH_QUERY ||
         msg->header.message_type == SENTINEL_MSG_EVENT_POLL ||
         msg->header.message_type == SENTINEL_MSG_EVENT_EMPTY ||
         msg->header.message_type == SENTINEL_MSG_SURFACE_STATUS_QUERY) &&
        msg->header.payload_length != 0u) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }

    return SENTINEL_STATUS_OK;
}

SentinelStatusCode sentinel_validate_policy_snapshot(
    const SentinelPolicySnapshot* snapshot,
    uint32_t current_policy_version
) {
    if (snapshot == NULL) {
        return SENTINEL_STATUS_POLICY_REJECTED;
    }
    if (snapshot->protocol_version != SENTINEL_PROTO_VERSION) {
        return SENTINEL_STATUS_INVALID_VERSION;
    }
    if (snapshot->policy_version == 0u || snapshot->policy_version < current_policy_version) {
        return SENTINEL_STATUS_POLICY_REJECTED;
    }
    if (snapshot->mode < SENTINEL_POLICY_TELEMETRY_ONLY ||
        snapshot->mode > SENTINEL_POLICY_CONTROLLED_ENFORCE) {
        return SENTINEL_STATUS_POLICY_REJECTED;
    }
    if (snapshot->decision_deadline_ms < SENTINEL_MIN_DEADLINE_MS ||
        snapshot->decision_deadline_ms > SENTINEL_MAX_DEADLINE_MS) {
        return SENTINEL_STATUS_POLICY_REJECTED;
    }
    if (snapshot->timeout_fallback != SENTINEL_FALLBACK_ALLOW_AND_LOG &&
        snapshot->timeout_fallback != SENTINEL_FALLBACK_AUDIT_AND_QUEUE) {
        return SENTINEL_STATUS_POLICY_REJECTED;
    }
    if (snapshot->cache_ttl_seconds < 5u || snapshot->cache_ttl_seconds > 3600u) {
        return SENTINEL_STATUS_POLICY_REJECTED;
    }
    if (snapshot->enforce_known_malicious_only != 1u) {
        return SENTINEL_STATUS_POLICY_REJECTED;
    }
    return SENTINEL_STATUS_OK;
}

SentinelStatusCode sentinel_validate_driver_record(
    const SentinelDriverRecordWire* record,
    size_t record_size
) {
    uint16_t i;

    if (record == NULL || record_size != sizeof(SentinelDriverRecordWire)) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }
    if (record->magic != SENTINEL_PROTO_MAGIC) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (record->protocol_version != SENTINEL_PROTO_VERSION) {
        return SENTINEL_STATUS_INVALID_VERSION;
    }
    if (record->operation < SENTINEL_DRV_OP_CREATE ||
        record->operation > SENTINEL_DRV_OP_WRITE) {
        return SENTINEL_STATUS_INVALID_TYPE;
    }
    if ((record->flags & ~SENTINEL_EVENT_FLAGS_MASK) != 0u || record->reserved != 0u) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (record->timestamp_utc_ns == 0u) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (record->is_reparse_point > 1u || record->is_ads > 1u) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (record->path_chars == 0u || record->path_chars >= SENTINEL_DRV_MAX_PATH_CHARS) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }
    for (i = 0u; i < record->path_chars; ++i) {
        uint16_t ch = record->path_utf16[i];
        if (ch < 0x20u || ch == 0x7Fu || ch == 0xFFFEu || ch == 0xFFFFu) {
            return SENTINEL_STATUS_MALFORMED_PAYLOAD;
        }
        if (ch >= 0xD800u && ch <= 0xDBFFu) {
            uint16_t low;
            if ((uint32_t)i + 1u >= (uint32_t)record->path_chars) {
                return SENTINEL_STATUS_MALFORMED_PAYLOAD;
            }
            low = record->path_utf16[++i];
            if (low < 0xDC00u || low > 0xDFFFu) {
                return SENTINEL_STATUS_MALFORMED_PAYLOAD;
            }
        } else if (ch >= 0xDC00u && ch <= 0xDFFFu) {
            return SENTINEL_STATUS_MALFORMED_PAYLOAD;
        }
    }
    if (record->path_utf16[record->path_chars] != 0u) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    return SENTINEL_STATUS_OK;
}

SentinelStatusCode sentinel_validate_kernel_verdict(
    const SentinelKernelVerdictUpdate* verdict,
    size_t verdict_size
) {
    if (verdict == NULL || verdict_size != sizeof(SentinelKernelVerdictUpdate)) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }
    if (verdict->magic != SENTINEL_MF_VERDICT_MAGIC) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (verdict->protocol_version != SENTINEL_PROTO_VERSION) {
        return SENTINEL_STATUS_INVALID_VERSION;
    }
    if (verdict->policy_version == 0u || verdict->path_hash == 0u) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (verdict->action > SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS) {
        return SENTINEL_STATUS_INVALID_TYPE;
    }
    /* expires_at_tick_ms == 0 is valid: win_service_main.c computes expiry from active_policy.cache_ttl_seconds. */
    return SENTINEL_STATUS_OK;
}

SentinelStatusCode sentinel_validate_surface_command(
    const SentinelSurfacePolicyCommand* cmd,
    size_t cmd_size
) {
    if (cmd == NULL || cmd_size != sizeof(SentinelSurfacePolicyCommand)) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }
    if (cmd->magic != SENTINEL_SURFACE_CFG_MAGIC ||
        cmd->flags != 0u ||
        cmd->reserved != 0u) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (cmd->protocol_version != SENTINEL_PROTO_VERSION) {
        return SENTINEL_STATUS_INVALID_VERSION;
    }
    if (cmd->action > (uint32_t)SENTINEL_SURFACE_ACTION_KILL_SWITCH) {
        return SENTINEL_STATUS_INVALID_TYPE;
    }
    if (cmd->action == (uint32_t)SENTINEL_SURFACE_ACTION_KILL_SWITCH) {
        return SENTINEL_STATUS_OK;
    }
    if (cmd->surface_mask == 0u || (cmd->surface_mask & ~SENTINEL_SURFACE_ALL) != 0u) {
        return SENTINEL_STATUS_POLICY_REJECTED;
    }
    if (cmd->action != (uint32_t)SENTINEL_SURFACE_ACTION_ROLLBACK && cmd->policy_version == 0u) {
        return SENTINEL_STATUS_POLICY_REJECTED;
    }
    return SENTINEL_STATUS_OK;
}

SentinelStatusCode sentinel_validate_amsi_request(const SentinelAmsiInspectRequest* req) {
    if (req == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (req->magic != SENTINEL_PROTO_MAGIC) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (req->protocol_version != SENTINEL_PROTO_VERSION) {
        return SENTINEL_STATUS_INVALID_VERSION;
    }
    if (req->content_size == 0u || req->content_size > (64u * 1024u * 1024u)) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }
    if (req->reserved[0] != 0u || req->reserved[1] != 0u || req->reserved[2] != 0u) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (!has_valid_bounded_cstr(req->app_name, sizeof(req->app_name), 0) ||
        !has_valid_bounded_cstr(req->content_name, sizeof(req->content_name), 1) ||
        !has_valid_bounded_cstr(req->sha256_hex, sizeof(req->sha256_hex), 1)) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    return SENTINEL_STATUS_OK;
}

SentinelStatusCode sentinel_validate_wfp_event(const SentinelWfpNetworkEvent* evt) {
    if (evt == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (evt->magic != SENTINEL_PROTO_MAGIC) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (evt->protocol_version != SENTINEL_PROTO_VERSION) {
        return SENTINEL_STATUS_INVALID_VERSION;
    }
    if (evt->outbound > 1u || evt->remote_port == 0u) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (!has_valid_bounded_cstr(evt->remote_addr, sizeof(evt->remote_addr), 0) ||
        !has_valid_bounded_cstr(evt->remote_host, sizeof(evt->remote_host), 1)) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    return SENTINEL_STATUS_OK;
}

const char* sentinel_status_name(SentinelStatusCode code) {
    switch (code) {
        case SENTINEL_STATUS_OK: return "ok";
        case SENTINEL_STATUS_TIMEOUT_FALLBACK: return "timeout_fallback";
        case SENTINEL_STATUS_QUEUE_OVERFLOW: return "queue_overflow";
        case SENTINEL_STATUS_INVALID_VERSION: return "invalid_version";
        case SENTINEL_STATUS_INVALID_LENGTH: return "invalid_length";
        case SENTINEL_STATUS_INVALID_TYPE: return "invalid_type";
        case SENTINEL_STATUS_MALFORMED_PAYLOAD: return "malformed_payload";
        case SENTINEL_STATUS_UNAUTHORIZED_CLIENT: return "unauthorized_client";
        case SENTINEL_STATUS_POLICY_REJECTED: return "policy_rejected";
        case SENTINEL_STATUS_ENGINE_UNAVAILABLE: return "engine_unavailable";
        case SENTINEL_STATUS_DISCONNECTED: return "disconnected";
        default: return "unknown";
    }
}
