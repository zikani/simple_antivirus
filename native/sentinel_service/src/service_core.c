#include "sentinel_service.h"

#include <stdio.h>
#include <string.h>

void sentinel_svc_init(SentinelServiceContext* ctx) {
    if (ctx == NULL) {
        return;
    }
    memset(ctx, 0, sizeof(*ctx));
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
}

SentinelStatusCode sentinel_svc_start(SentinelServiceContext* ctx) {
    if (ctx == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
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
    if (!ctx->health.service_running) {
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

SentinelStatusCode sentinel_svc_pop_event(
    SentinelServiceContext* ctx,
    SentinelIpcMessage* out_msg
) {
    if (ctx == NULL || out_msg == NULL) {
        return SENTINEL_STATUS_MALFORMED_PAYLOAD;
    }
    if (ctx->count == 0u) {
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
    ctx->health.active_policy_version = snapshot->policy_version;
    ctx->health.policy_mode = snapshot->mode;
    return SENTINEL_STATUS_OK;
}

SentinelServiceHealth sentinel_svc_get_health(const SentinelServiceContext* ctx) {
    SentinelServiceHealth empty;
    if (ctx == NULL) {
        memset(&empty, 0, sizeof(empty));
        return empty;
    }
    return ctx->health;
}
