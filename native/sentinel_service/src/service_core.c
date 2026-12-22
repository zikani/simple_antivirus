#include "sentinel_service.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int escape_json_string(const char* src, char* dst, size_t dst_cap) {
    size_t in = 0u, out = 0u;
    if (src == NULL || dst == NULL || dst_cap == 0u) return 0;
    while (src[in] != '\0') {
        unsigned char ch = (unsigned char)src[in++];
        if (ch == '"' || ch == '\\') {
            if (out + 2u >= dst_cap) return 0;
            dst[out++] = '\\';
            dst[out++] = (char)ch;
        } else if (ch < 0x20u) {
            return 0;
        } else {
            if (out + 1u >= dst_cap) return 0;
            dst[out++] = (char)ch;
        }
    }
    dst[out] = '\0';
    return 1;
}

static int encode_utf16le_to_utf8(
    const uint16_t* src,
    uint16_t src_chars,
    char* dst,
    size_t dst_cap
) {
    size_t out = 0u;
    uint16_t i = 0u;

    if (src == NULL || dst == NULL || dst_cap == 0u) {
        return 0;
    }

    while (i < src_chars) {
        uint32_t cp = src[i++];
        if (cp >= 0xD800u && cp <= 0xDBFFu) {
            uint16_t low;
            if (i >= src_chars) {
                return 0;
            }
            low = src[i++];
            if (low < 0xDC00u || low > 0xDFFFu) {
                return 0;
            }
            cp = 0x10000u + (((cp - 0xD800u) << 10) | (uint32_t)(low - 0xDC00u));
        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            return 0;
        }

        if (cp < 0x80u) {
            if (out + 1u >= dst_cap) {
                return 0;
            }
            dst[out++] = (char)cp;
        } else if (cp < 0x800u) {
            if (out + 2u >= dst_cap) {
                return 0;
            }
            dst[out++] = (char)(0xC0u | (cp >> 6));
            dst[out++] = (char)(0x80u | (cp & 0x3Fu));
        } else if (cp < 0x10000u) {
            if (out + 3u >= dst_cap) {
                return 0;
            }
            dst[out++] = (char)(0xE0u | (cp >> 12));
            dst[out++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            dst[out++] = (char)(0x80u | (cp & 0x3Fu));
        } else {
            if (out + 4u >= dst_cap) {
                return 0;
            }
            dst[out++] = (char)(0xF0u | (cp >> 18));
            dst[out++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
            dst[out++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
            dst[out++] = (char)(0x80u | (cp & 0x3Fu));
        }
    }

    dst[out] = '\0';
    return out > 0u;
}

void sentinel_svc_init(SentinelServiceContext* ctx) {
    if (ctx == NULL) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
    ctx->queue = (SentinelIpcMessage*)calloc(SENTINEL_SVC_MAX_QUEUE, sizeof(*ctx->queue));
    ctx->health.queue_capacity = SENTINEL_SVC_MAX_QUEUE;
    ctx->health.active_policy_version = 1u;
    ctx->health.policy_mode = SENTINEL_POLICY_TELEMETRY_ONLY;

    ctx->active_policy.protocol_version = SENTINEL_PROTO_VERSION;
    ctx->active_policy.policy_version = 1u;
    ctx->active_policy.mode = SENTINEL_POLICY_TELEMETRY_ONLY;
    ctx->active_policy.decision_deadline_ms = SENTINEL_DEFAULT_DEADLINE_MS;
    ctx->active_policy.timeout_fallback = SENTINEL_FALLBACK_ALLOW_AND_LOG;
    ctx->active_policy.cache_ttl_seconds = 60u;
    ctx->active_policy.enforce_known_malicious_only = 1u;

    ctx->surface_status.protocol_version = SENTINEL_PROTO_VERSION;
    ctx->surface_status.enabled_surfaces = SENTINEL_SURFACE_NONE;
    ctx->surface_status.kill_switch_active = 0u;
    ctx->surface_status.policy_version = 1u;
    ctx->surface_status.active_mode = SENTINEL_POLICY_TELEMETRY_ONLY;
    ctx->surface_status.decision_deadline_ms = SENTINEL_DEFAULT_DEADLINE_MS;
}

SentinelStatusCode sentinel_svc_start(SentinelServiceContext* ctx) {
    if (ctx == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (ctx->queue == NULL) {
        ctx->queue = (SentinelIpcMessage*)calloc(SENTINEL_SVC_MAX_QUEUE, sizeof(*ctx->queue));
        if (ctx->queue == NULL) {
            return SENTINEL_STATUS_ENGINE_UNAVAILABLE;
        }
    }
    ctx->health.service_running = 1u;
    return SENTINEL_STATUS_OK;
}

void sentinel_svc_stop(SentinelServiceContext* ctx) {
    if (ctx == NULL) {
        return;
    }
    ctx->health.service_running = 0u;
    ctx->health.driver_connected = 0u;
    ctx->health.engine_connected = 0u;
    free(ctx->queue);
    ctx->queue = NULL;
    ctx->head = 0u;
    ctx->tail = 0u;
    ctx->count = 0u;
    ctx->health.queue_depth = 0u;
}

void sentinel_svc_set_driver_connected(SentinelServiceContext* ctx, uint32_t connected) {
    if (ctx == NULL) {
        return;
    }
    if (ctx->health.driver_connected && !connected) {
        ctx->health.disconnect_count += 1u;
    }
    ctx->health.driver_connected = connected ? 1u : 0u;
}

void sentinel_svc_set_engine_connected(SentinelServiceContext* ctx, uint32_t connected) {
    if (ctx == NULL) {
        return;
    }
    if (ctx->health.engine_connected && !connected) {
        ctx->health.disconnect_count += 1u;
    }
    ctx->health.engine_connected = connected ? 1u : 0u;
}

void sentinel_svc_record_disconnect(SentinelServiceContext* ctx) {
    if (ctx == NULL) {
        return;
    }
    ctx->health.disconnect_count += 1u;
}

SentinelStatusCode sentinel_svc_submit_message(
    SentinelServiceContext* ctx,
    const SentinelIpcMessage* msg,
    uint32_t client_authorized
) {
    SentinelStatusCode status;

    if (ctx == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (!ctx->health.service_running || ctx->queue == NULL) {
        return SENTINEL_STATUS_DISCONNECTED;
    }
    if (!client_authorized) {
        ctx->health.rejected_messages += 1u;
        return SENTINEL_STATUS_UNAUTHORIZED_CLIENT;
    }

    status = sentinel_validate_message(msg);
    if (status != SENTINEL_STATUS_OK) {
        ctx->health.rejected_messages += 1u;
        return status;
    }

    ctx->health.events_received += 1u;
    if (msg->header.status_code == SENTINEL_STATUS_TIMEOUT_FALLBACK) {
        ctx->health.timeout_fallbacks += 1u;
    }

    if (ctx->count >= SENTINEL_SVC_MAX_QUEUE) {
        ctx->health.overflow_drops += 1u;
        return SENTINEL_STATUS_QUEUE_OVERFLOW;
    }

    ctx->queue[ctx->tail] = *msg;
    ctx->tail = (ctx->tail + 1u) % SENTINEL_SVC_MAX_QUEUE;
    ctx->count += 1u;
    ctx->health.queue_depth = ctx->count;
    return SENTINEL_STATUS_OK;
}

SentinelStatusCode sentinel_svc_ingest_driver_record(
    SentinelServiceContext* ctx,
    const void* raw_record,
    size_t record_size
) {
    const SentinelDriverRecordWire* record = (const SentinelDriverRecordWire*)raw_record;
    SentinelStatusCode status;
    SentinelIpcMessage msg;
    uint32_t flags = 0u;

    if (ctx == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (!ctx->health.service_running) {
        return SENTINEL_STATUS_DISCONNECTED;
    }

    status = sentinel_validate_driver_record(record, record_size);
    if (status != SENTINEL_STATUS_OK) {
        ctx->health.rejected_messages += 1u;
        return status;
    }

    memset(&msg, 0, sizeof(msg));
    ctx->next_driver_seq += 1u;

    flags = record->flags;
    if (record->operation == SENTINEL_DRV_OP_CLEANUP_MODIFIED ||
        record->operation == SENTINEL_DRV_OP_WRITE) {
        flags |= SENTINEL_FLAG_MODIFIED;
    } else if (record->operation == SENTINEL_DRV_OP_RENAME) {
        flags |= SENTINEL_FLAG_RENAME;
    } else if (record->operation == SENTINEL_DRV_OP_PROCESS_CREATE) {
        flags |= SENTINEL_FLAG_EXECUTE_INTENT;
    } else if (record->operation == SENTINEL_DRV_OP_IMAGE_LOAD) {
        flags |= SENTINEL_FLAG_IMAGE_LOAD | SENTINEL_FLAG_EXECUTE_INTENT;
    } else if (record->operation == SENTINEL_DRV_OP_OB_HANDLE_STRIP ||
               record->operation == SENTINEL_DRV_OP_REGISTRY_PROTECT) {
        flags |= SENTINEL_FLAG_PROCESS_PROTECT;
    } else if (record->operation == SENTINEL_DRV_OP_WFP_NETWORK) {
        flags |= SENTINEL_FLAG_NETWORK_CONNECT;
    }
    if (record->is_reparse_point) {
        flags |= SENTINEL_FLAG_REPARSE_POINT;
    }
    if (record->is_ads) {
        flags |= SENTINEL_FLAG_ADS;
    }

    msg.header.magic = SENTINEL_PROTO_MAGIC;
    msg.header.protocol_version = SENTINEL_PROTO_VERSION;
    msg.header.message_type = SENTINEL_MSG_FILE_EVENT;
    msg.header.payload_length = 0u;
    msg.header.flags = flags;
    msg.header.status_code = SENTINEL_STATUS_OK;
    msg.header.timestamp_utc_ns = record->timestamp_utc_ns;

    snprintf(
        msg.header.request_id,
        sizeof(msg.header.request_id),
        "drv-req-%llu",
        (unsigned long long)ctx->next_driver_seq
    );
    snprintf(
        msg.header.correlation_id,
        sizeof(msg.header.correlation_id),
        "drv-pid-%u-%llu",
        (unsigned)record->process_id,
        (unsigned long long)ctx->next_driver_seq
    );

    if (record->operation == SENTINEL_DRV_OP_PROCESS_CREATE ||
        record->operation == SENTINEL_DRV_OP_IMAGE_LOAD ||
        record->operation == SENTINEL_DRV_OP_PROCESS_EXIT) {
        char imagePath[SENTINEL_MAX_PATH_CHARS];
        char escapedPath[SENTINEL_MAX_PAYLOAD_BYTES];
        const char* eventKind = record->operation == SENTINEL_DRV_OP_PROCESS_CREATE
            ? "create"
            : (record->operation == SENTINEL_DRV_OP_IMAGE_LOAD ? "image_load" : "exit");
        int payloadLength;
        imagePath[0] = '\0';
        if (record->operation != SENTINEL_DRV_OP_PROCESS_EXIT &&
            !encode_utf16le_to_utf8(record->path_utf16, record->path_chars,
                                    imagePath, sizeof(imagePath))) {
            ctx->health.rejected_messages += 1u;
            return SENTINEL_STATUS_MALFORMED_PAYLOAD;
        }
        if (!escape_json_string(imagePath, escapedPath, sizeof(escapedPath))) {
            ctx->health.rejected_messages += 1u;
            return SENTINEL_STATUS_MALFORMED_PAYLOAD;
        }
        msg.header.message_type = SENTINEL_MSG_PROCESS_EVENT;
        payloadLength = snprintf(
            (char*)msg.payload, sizeof(msg.payload),
            "{\"process_event\":\"%s\",\"process_id\":%u,"
            "\"create_time_100ns\":%llu,\"parent_process_id\":%u,"
            "\"image_path\":\"%s\",\"timestamp_utc_ns\":%llu}",
            eventKind, (unsigned)record->process_id,
            (unsigned long long)record->create_time_100ns,
            (unsigned)record->parent_process_id, escapedPath,
            (unsigned long long)record->timestamp_utc_ns
        );
        if (payloadLength <= 0 || (size_t)payloadLength >= sizeof(msg.payload)) {
            ctx->health.rejected_messages += 1u;
            return SENTINEL_STATUS_INVALID_LENGTH;
        }
        msg.header.payload_length = (uint32_t)payloadLength;
        msg.has_file_identity = 0u;
        return sentinel_svc_submit_message(ctx, &msg, 1u);
    }

    msg.has_file_identity = 1u;
    msg.file_identity.volume_serial = record->volume_serial;
    msg.file_identity.size_bytes = record->file_size_bytes;
    msg.file_identity.mtime_ns = record->mtime_ns;
    msg.file_identity.is_reparse_point = record->is_reparse_point;
    msg.file_identity.is_ads = record->is_ads;
    snprintf(
        msg.file_identity.file_id,
        sizeof(msg.file_identity.file_id),
        "%08llx-%08llx",
        (unsigned long long)record->volume_serial,
        (unsigned long long)ctx->next_driver_seq
    );

    if (!encode_utf16le_to_utf8(
            record->path_utf16,
            record->path_chars,
            msg.file_identity.path,
            sizeof(msg.file_identity.path)
        )) {
        ctx->health.rejected_messages += 1u;
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }

    if (record->process_id != 0u && record->create_time_100ns != 0u) {
        int payloadLength = snprintf(
            (char*)msg.payload,
            sizeof(msg.payload),
            "{\"process_context\":{\"process_id\":%u,"
            "\"create_time_100ns\":%llu}}",
            (unsigned)record->process_id,
            (unsigned long long)record->create_time_100ns
        );
        if (payloadLength <= 0 || (size_t)payloadLength >= sizeof(msg.payload)) {
            ctx->health.rejected_messages += 1u;
            return SENTINEL_STATUS_INVALID_LENGTH;
        }
        msg.header.payload_length = (uint32_t)payloadLength;
    }

    return sentinel_svc_submit_message(ctx, &msg, 1u);
}

SentinelStatusCode sentinel_svc_pop_event(
    SentinelServiceContext* ctx,
    SentinelIpcMessage* out_msg
) {
    if (ctx == NULL || out_msg == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (ctx->queue == NULL || ctx->count == 0u) {
        return SENTINEL_STATUS_DISCONNECTED;
    }

    *out_msg = ctx->queue[ctx->head];
    memset(&ctx->queue[ctx->head], 0, sizeof(ctx->queue[ctx->head]));
    ctx->head = (ctx->head + 1u) % SENTINEL_SVC_MAX_QUEUE;
    ctx->count -= 1u;
    ctx->health.queue_depth = ctx->count;
    ctx->health.events_dispatched += 1u;
    return SENTINEL_STATUS_OK;
}

SentinelStatusCode sentinel_svc_emit_mock_event(
    SentinelServiceContext* ctx,
    const char* path,
    uint32_t flags,
    uint64_t size_bytes,
    uint64_t timestamp_utc_ns
) {
    SentinelIpcMessage msg;
    size_t path_len;

    if (ctx == NULL || path == NULL || path[0] == '\0') {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    path_len = strlen(path);
    if (path_len >= SENTINEL_MAX_PATH_CHARS) {
        return SENTINEL_STATUS_INVALID_LENGTH;
    }

    memset(&msg, 0, sizeof(msg));
    ctx->next_mock_seq += 1u;

    msg.header.magic = SENTINEL_PROTO_MAGIC;
    msg.header.protocol_version = SENTINEL_PROTO_VERSION;
    msg.header.message_type = SENTINEL_MSG_MOCK_EVENT;
    msg.header.payload_length = 0u;
    msg.header.flags = flags;
    msg.header.status_code = SENTINEL_STATUS_OK;
    msg.header.timestamp_utc_ns = timestamp_utc_ns ? timestamp_utc_ns : 1u;

    snprintf(
        msg.header.request_id,
        sizeof(msg.header.request_id),
        "mock-req-%llu",
        (unsigned long long)ctx->next_mock_seq
    );
    snprintf(
        msg.header.correlation_id,
        sizeof(msg.header.correlation_id),
        "mock-corr-%llu",
        (unsigned long long)ctx->next_mock_seq
    );

    msg.has_file_identity = 1u;
    msg.file_identity.volume_serial = 0x534E544Cu;
    msg.file_identity.size_bytes = size_bytes;
    msg.file_identity.mtime_ns = timestamp_utc_ns ? timestamp_utc_ns : 1u;
    msg.file_identity.is_reparse_point = (flags & SENTINEL_FLAG_REPARSE_POINT) ? 1u : 0u;
    msg.file_identity.is_ads = (flags & SENTINEL_FLAG_ADS) ? 1u : 0u;
    snprintf(
        msg.file_identity.file_id,
        sizeof(msg.file_identity.file_id),
        "000000000000%04llx",
        (unsigned long long)ctx->next_mock_seq
    );
    memcpy(msg.file_identity.path, path, path_len + 1u);

    return sentinel_svc_submit_message(ctx, &msg, 1u);
}

SentinelStatusCode sentinel_svc_apply_policy(
    SentinelServiceContext* ctx,
    const SentinelPolicySnapshot* snapshot
) {
    SentinelStatusCode status;

    if (ctx == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }

    status = sentinel_validate_policy_snapshot(snapshot, ctx->active_policy.policy_version);
    if (status != SENTINEL_STATUS_OK) {
        ctx->health.rejected_messages += 1u;
        return status;
    }

    ctx->active_policy = *snapshot;
    ctx->pending_verdicts = 0u;
    ctx->verdict_drops = 0u;
    memset(ctx->verdicts, 0, sizeof(ctx->verdicts));
    ctx->health.active_policy_version = snapshot->policy_version;
    ctx->health.policy_mode = snapshot->mode;
    if (!ctx->surface_status.kill_switch_active) {
        ctx->surface_status.active_mode = snapshot->mode;
    }
    ctx->surface_status.decision_deadline_ms = snapshot->decision_deadline_ms;
    return SENTINEL_STATUS_OK;
}

SentinelStatusCode sentinel_svc_submit_kernel_verdict(
    SentinelServiceContext* ctx,
    const SentinelKernelVerdictUpdate* verdict
) {
    if (ctx == NULL || verdict == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (!ctx->health.service_running) {
        return SENTINEL_STATUS_DISCONNECTED;
    }
    {
        SentinelStatusCode status = sentinel_validate_kernel_verdict(verdict, sizeof(*verdict));
        if (status != SENTINEL_STATUS_OK) {
            ctx->health.rejected_messages += 1u;
            return status;
        }
    }
    if (verdict->policy_version != ctx->active_policy.policy_version) {
        ctx->health.rejected_messages += 1u;
        return SENTINEL_STATUS_POLICY_REJECTED;
    }
    if (ctx->pending_verdicts >= 64u) {
        ctx->health.overflow_drops += 1u;
        ctx->verdict_drops += 1u;
        return SENTINEL_STATUS_QUEUE_OVERFLOW;
    }
    ctx->verdicts[ctx->pending_verdicts++] = *verdict;
    return SENTINEL_STATUS_OK;
}

uint32_t sentinel_svc_take_kernel_verdicts(
    SentinelServiceContext* ctx,
    SentinelKernelVerdictUpdate* out_verdicts,
    uint32_t max_count
) {
    uint32_t i;
    if (ctx == NULL || out_verdicts == NULL || max_count == 0u) {
        return 0u;
    }
    for (i = 0u; i < max_count && ctx->pending_verdicts > 0u; ++i) {
        out_verdicts[i] = ctx->verdicts[--ctx->pending_verdicts];
    }
    return i;
}

static void init_reply_envelope(
    SentinelIpcMessage* reply,
    const SentinelIpcMessage* req,
    SentinelMessageType type,
    SentinelStatusCode status
) {
    memset(reply, 0, sizeof(*reply));
    reply->header.magic = SENTINEL_PROTO_MAGIC;
    reply->header.protocol_version = SENTINEL_PROTO_VERSION;
    reply->header.message_type = (uint32_t)type;
    reply->header.status_code = (uint32_t)status;
    reply->header.timestamp_utc_ns = (req && req->header.timestamp_utc_ns) ? req->header.timestamp_utc_ns : 1u;
    if (req && req->header.request_id[0] != '\0') {
        memcpy(reply->header.request_id, req->header.request_id, SENTINEL_MAX_ID_CHARS);
        reply->header.request_id[SENTINEL_MAX_ID_CHARS - 1u] = '\0';
    } else {
        snprintf(reply->header.request_id, sizeof(reply->header.request_id), "svc-reply");
    }
    if (req && req->header.correlation_id[0] != '\0') {
        memcpy(reply->header.correlation_id, req->header.correlation_id, SENTINEL_MAX_ID_CHARS);
        reply->header.correlation_id[SENTINEL_MAX_ID_CHARS - 1u] = '\0';
    } else {
        snprintf(reply->header.correlation_id, sizeof(reply->header.correlation_id), "svc-corr");
    }
}

SentinelStatusCode sentinel_svc_handle_rpc_request(
    SentinelServiceContext* ctx,
    const SentinelIpcMessage* req,
    uint32_t client_authorized,
    SentinelIpcMessage* out_reply
) {
    SentinelStatusCode status;

    if (ctx == NULL || out_reply == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (!ctx->health.service_running) {
        init_reply_envelope(out_reply, req, SENTINEL_MSG_ERROR, SENTINEL_STATUS_DISCONNECTED);
        return SENTINEL_STATUS_DISCONNECTED;
    }
    if (!client_authorized) {
        ctx->health.rejected_messages += 1u;
        init_reply_envelope(out_reply, req, SENTINEL_MSG_ERROR, SENTINEL_STATUS_UNAUTHORIZED_CLIENT);
        return SENTINEL_STATUS_UNAUTHORIZED_CLIENT;
    }

    status = sentinel_validate_message(req);
    if (status != SENTINEL_STATUS_OK) {
        ctx->health.rejected_messages += 1u;
        init_reply_envelope(out_reply, req, SENTINEL_MSG_ERROR, status);
        return status;
    }

    if (req->header.message_type == SENTINEL_MSG_HEALTH_QUERY) {
        SentinelServiceHealth h = sentinel_svc_get_health(ctx);
        init_reply_envelope(out_reply, req, SENTINEL_MSG_HEALTH_REPORT, SENTINEL_STATUS_OK);
        out_reply->header.payload_length = (uint32_t)sizeof(SentinelServiceHealth);
        memcpy(out_reply->payload, &h, sizeof(SentinelServiceHealth));
        return SENTINEL_STATUS_OK;
    }

    if (req->header.message_type == SENTINEL_MSG_EVENT_POLL) {
        SentinelIpcMessage popped;
        if (sentinel_svc_pop_event(ctx, &popped) == SENTINEL_STATUS_OK) {
            *out_reply = popped;
            return SENTINEL_STATUS_OK;
        }
        init_reply_envelope(out_reply, req, SENTINEL_MSG_EVENT_EMPTY, SENTINEL_STATUS_OK);
        return SENTINEL_STATUS_OK;
    }

    if (req->header.message_type == SENTINEL_MSG_POLICY_SNAPSHOT_PUSH) {
        SentinelPolicySnapshot snap;
        memcpy(&snap, req->payload, sizeof(SentinelPolicySnapshot));
        status = sentinel_svc_apply_policy(ctx, &snap);
        init_reply_envelope(
            out_reply,
            req,
            (status == SENTINEL_STATUS_OK) ? SENTINEL_MSG_ACK : SENTINEL_MSG_ERROR,
            status
        );
        return status;
    }

    if (req->header.message_type == SENTINEL_MSG_VERDICT_UPDATE) {
        SentinelKernelVerdictUpdate verdict;
        memcpy(&verdict, req->payload, sizeof(verdict));
        status = sentinel_svc_submit_kernel_verdict(ctx, &verdict);
        init_reply_envelope(
            out_reply,
            req,
            (status == SENTINEL_STATUS_OK) ? SENTINEL_MSG_ACK : SENTINEL_MSG_ERROR,
            status
        );
        return status;
    }

    if (req->header.message_type == SENTINEL_MSG_SURFACE_STATUS_QUERY) {
        SentinelSurfaceStatus st = sentinel_svc_get_surface_status(ctx);
        init_reply_envelope(out_reply, req, SENTINEL_MSG_SURFACE_STATUS_REPORT, SENTINEL_STATUS_OK);
        out_reply->header.payload_length = (uint32_t)sizeof(SentinelSurfaceStatus);
        memcpy(out_reply->payload, &st, sizeof(SentinelSurfaceStatus));
        return SENTINEL_STATUS_OK;
    }

    if (req->header.message_type == SENTINEL_MSG_SURFACE_POLICY_UPDATE) {
        SentinelSurfacePolicyCommand cmd;
        SentinelSurfaceStatus st;
        memcpy(&cmd, req->payload, sizeof(cmd));
        status = sentinel_svc_apply_surface_command(ctx, &cmd);
        st = sentinel_svc_get_surface_status(ctx);
        init_reply_envelope(
            out_reply,
            req,
            (status == SENTINEL_STATUS_OK) ? SENTINEL_MSG_SURFACE_STATUS_REPORT : SENTINEL_MSG_ERROR,
            status
        );
        if (status == SENTINEL_STATUS_OK) {
            out_reply->header.payload_length = (uint32_t)sizeof(SentinelSurfaceStatus);
            memcpy(out_reply->payload, &st, sizeof(SentinelSurfaceStatus));
        }
        return status;
    }

    status = sentinel_svc_submit_message(ctx, req, client_authorized);
    init_reply_envelope(
        out_reply,
        req,
        (status == SENTINEL_STATUS_OK) ? SENTINEL_MSG_ACK : SENTINEL_MSG_ERROR,
        status
    );
    return status;
}

SentinelStatusCode sentinel_svc_apply_surface_command(
    SentinelServiceContext* ctx,
    const SentinelSurfacePolicyCommand* cmd
) {
    SentinelStatusCode status;

    if (ctx == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (!ctx->health.service_running) {
        return SENTINEL_STATUS_DISCONNECTED;
    }

    status = sentinel_validate_surface_command(cmd, sizeof(*cmd));
    if (status != SENTINEL_STATUS_OK) {
        ctx->health.rejected_messages += 1u;
        return status;
    }

    if (cmd->action == (uint32_t)SENTINEL_SURFACE_ACTION_KILL_SWITCH) {
        ctx->surface_status.kill_switch_active = 1u;
        ctx->surface_status.enabled_surfaces = SENTINEL_SURFACE_NONE;
        ctx->surface_status.kill_switch_activations += 1u;
        ctx->surface_status.policy_version += 1u;
        ctx->surface_status.active_mode = SENTINEL_POLICY_TELEMETRY_ONLY;
        ctx->active_policy.mode = SENTINEL_POLICY_TELEMETRY_ONLY;
        ctx->health.policy_mode = SENTINEL_POLICY_TELEMETRY_ONLY;
    } else if (cmd->action == (uint32_t)SENTINEL_SURFACE_ACTION_ROLLBACK) {
        ctx->surface_status.enabled_surfaces &= ~cmd->surface_mask;
        ctx->surface_status.policy_version += 1u;
    } else if (cmd->action == (uint32_t)SENTINEL_SURFACE_ACTION_ENABLE) {
        if (cmd->policy_version < ctx->surface_status.policy_version ||
            ctx->surface_status.kill_switch_active) {
            ctx->health.rejected_messages += 1u;
            return SENTINEL_STATUS_POLICY_REJECTED;
        }
        ctx->surface_status.enabled_surfaces |= cmd->surface_mask;
        ctx->surface_status.policy_version = cmd->policy_version;
    } else if (cmd->action == (uint32_t)SENTINEL_SURFACE_ACTION_DISABLE) {
        if (cmd->policy_version < ctx->surface_status.policy_version) {
            ctx->health.rejected_messages += 1u;
            return SENTINEL_STATUS_POLICY_REJECTED;
        }
        ctx->surface_status.enabled_surfaces &= ~cmd->surface_mask;
        ctx->surface_status.policy_version = cmd->policy_version;
    }

    if (ctx->pending_surface_cmds < 16u) {
        ctx->surface_cmds[ctx->pending_surface_cmds++] = *cmd;
    } else {
        ctx->health.overflow_drops += 1u;
    }
    return SENTINEL_STATUS_OK;
}

uint32_t sentinel_svc_take_surface_commands(
    SentinelServiceContext* ctx,
    SentinelSurfacePolicyCommand* out_cmds,
    uint32_t max_count
) {
    uint32_t count;
    uint32_t i;
    if (ctx == NULL || out_cmds == NULL || max_count == 0u || ctx->pending_surface_cmds == 0u) {
        return 0u;
    }
    count = (ctx->pending_surface_cmds < max_count) ? ctx->pending_surface_cmds : max_count;
    for (i = 0u; i < count; ++i) {
        out_cmds[i] = ctx->surface_cmds[i];
    }
    if (count < ctx->pending_surface_cmds) {
        memmove(
            ctx->surface_cmds,
            ctx->surface_cmds + count,
            (ctx->pending_surface_cmds - count) * sizeof(ctx->surface_cmds[0])
        );
    }
    ctx->pending_surface_cmds -= count;
    return count;
}

SentinelSurfaceStatus sentinel_svc_get_surface_status(const SentinelServiceContext* ctx) {
    SentinelSurfaceStatus empty;
    if (ctx == NULL) {
        memset(&empty, 0, sizeof(empty));
        return empty;
    }
    return ctx->surface_status;
}

SentinelServiceHealth sentinel_svc_get_health(const SentinelServiceContext* ctx) {
    SentinelServiceHealth empty;
    if (ctx == NULL) {
        memset(&empty, 0, sizeof(empty));
        return empty;
    }
    return ctx->health;
}
