#ifndef SENTINEL_MINIFILTER_PROTOCOL_H
#define SENTINEL_MINIFILTER_PROTOCOL_H

#ifdef _KERNEL_MODE
#include <fltKernel.h>
typedef UINT8 uint8_t;
typedef UINT16 uint16_t;
typedef UINT32 uint32_t;
typedef UINT64 uint64_t;
#else
#include <stdint.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define SENTINEL_MF_PROTO_MAGIC       0x4C544E53u /* 'SNTL' */
#define SENTINEL_MF_CONNECT_MAGIC     0x43544E53u /* 'SNTC' */
#define SENTINEL_MF_PROTO_VERSION     1u
#define SENTINEL_MF_MAX_PATH_CHARS    512u
#define SENTINEL_MF_RING_CAPACITY     512u
#define SENTINEL_MF_POLICY_CACHE_SIZE 256u
#define SENTINEL_MF_MAX_DEADLINE_MS   250u
#define SENTINEL_MF_POOL_TAG          0x534E546Cu /* 'ltNS' */

typedef enum SentinelMfMode {
    SENTINEL_MF_MODE_TELEMETRY_ONLY = 1,
    SENTINEL_MF_MODE_AUDIT_ONLY = 2,
    SENTINEL_MF_MODE_CONTROLLED_ENFORCE = 3
} SentinelMfMode;

typedef enum SentinelMfOperation {
    SENTINEL_MF_OP_CREATE = 1,
    SENTINEL_MF_OP_CLEANUP_MODIFIED = 2,
    SENTINEL_MF_OP_RENAME = 3,
    SENTINEL_MF_OP_DELETE = 4
} SentinelMfOperation;

typedef enum SentinelMfVerdictAction {
    SENTINEL_MF_ACTION_ALLOW = 0,
    SENTINEL_MF_ACTION_AUDIT_LOG = 1,
    SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS = 2
} SentinelMfVerdictAction;

typedef struct SentinelMfConnectContext {
    uint32_t magic;
    uint32_t protocol_version;
} SentinelMfConnectContext;

typedef struct SentinelMfEventRecord {
    uint32_t magic;
    uint32_t protocol_version;
    uint32_t operation;
    uint32_t flags;
    uint64_t timestamp_utc_ns;
    uint64_t volume_serial;
    uint64_t file_size_bytes;
    uint64_t mtime_ns;
    uint32_t process_id;
    uint32_t is_reparse_point;
    uint32_t is_ads;
    uint16_t path_chars;
    uint16_t reserved;
    uint16_t path_utf16[SENTINEL_MF_MAX_PATH_CHARS];
} SentinelMfEventRecord;

typedef struct SentinelMfPolicyDecision {
    uint32_t protocol_version;
    uint32_t policy_version;
    uint64_t volume_serial;
    uint64_t file_size_bytes;
    uint64_t mtime_ns;
    uint32_t action;
    uint32_t expires_at_tick_ms;
} SentinelMfPolicyDecision;

typedef struct SentinelMfRingMetrics {
    uint64_t enqueued;
    uint64_t overflow_drops;
    uint64_t port_send_failures;
    uint64_t timeout_fallbacks;
    uint32_t active_mode;
    uint32_t decision_deadline_ms;
} SentinelMfRingMetrics;

typedef struct SentinelMfRingBuffer {
    SentinelMfEventRecord entries[SENTINEL_MF_RING_CAPACITY];
    uint32_t head;
    uint32_t tail;
    uint32_t count;
    SentinelMfRingMetrics metrics;
} SentinelMfRingBuffer;

static __inline void sentinel_mf_ring_init(SentinelMfRingBuffer* ring) {
    uint32_t i;
    if (!ring) {
        return;
    }
    ring->head = 0u;
    ring->tail = 0u;
    ring->count = 0u;
    ring->metrics.enqueued = 0u;
    ring->metrics.overflow_drops = 0u;
    ring->metrics.port_send_failures = 0u;
    ring->metrics.timeout_fallbacks = 0u;
    ring->metrics.active_mode = SENTINEL_MF_MODE_TELEMETRY_ONLY;
    ring->metrics.decision_deadline_ms = 75u;
    for (i = 0u; i < SENTINEL_MF_RING_CAPACITY; ++i) {
        ring->entries[i].magic = 0u;
    }
}

static __inline int sentinel_mf_ring_push(
    SentinelMfRingBuffer* ring,
    const SentinelMfEventRecord* record
) {
    if (!ring || !record) {
        return 0;
    }
    if (record->magic != SENTINEL_MF_PROTO_MAGIC ||
        record->protocol_version != SENTINEL_MF_PROTO_VERSION ||
        record->path_chars > SENTINEL_MF_MAX_PATH_CHARS) {
        return 0;
    }
    if (ring->count >= SENTINEL_MF_RING_CAPACITY) {
        ring->metrics.overflow_drops += 1u;
        return 0;
    }
    ring->entries[ring->tail] = *record;
    ring->tail = (ring->tail + 1u) % SENTINEL_MF_RING_CAPACITY;
    ring->count += 1u;
    ring->metrics.enqueued += 1u;
    return 1;
}

static __inline int sentinel_mf_ring_pop(
    SentinelMfRingBuffer* ring,
    SentinelMfEventRecord* out_record
) {
    if (!ring || !out_record || ring->count == 0u) {
        return 0;
    }
    *out_record = ring->entries[ring->head];
    ring->head = (ring->head + 1u) % SENTINEL_MF_RING_CAPACITY;
    ring->count -= 1u;
    return 1;
}

static __inline SentinelMfVerdictAction sentinel_mf_evaluate_fallback(
    SentinelMfRingBuffer* ring,
    uint32_t port_connected,
    uint32_t service_timed_out,
    const SentinelMfPolicyDecision* cached_decision,
    uint32_t current_tick_ms
) {
    if (!ring) {
        return SENTINEL_MF_ACTION_ALLOW;
    }
    if (ring->metrics.active_mode == SENTINEL_MF_MODE_TELEMETRY_ONLY) {
        return SENTINEL_MF_ACTION_ALLOW;
    }
    if (!port_connected || service_timed_out) {
        ring->metrics.timeout_fallbacks += 1u;
        return SENTINEL_MF_ACTION_AUDIT_LOG;
    }
    if (cached_decision &&
        cached_decision->protocol_version == SENTINEL_MF_PROTO_VERSION &&
        current_tick_ms <= cached_decision->expires_at_tick_ms) {
        if (ring->metrics.active_mode == SENTINEL_MF_MODE_AUDIT_ONLY &&
            cached_decision->action == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS) {
            return SENTINEL_MF_ACTION_AUDIT_LOG;
        }
        return (SentinelMfVerdictAction)cached_decision->action;
    }
    return SENTINEL_MF_ACTION_AUDIT_LOG;
}

static __inline int sentinel_mf_validate_connect_context(
    const SentinelMfConnectContext* ctx,
    uint32_t ctx_size
) {
    if (!ctx || ctx_size != (uint32_t)sizeof(SentinelMfConnectContext)) {
        return 0;
    }
    if (ctx->magic != SENTINEL_MF_CONNECT_MAGIC ||
        ctx->protocol_version != SENTINEL_MF_PROTO_VERSION) {
        return 0;
    }
    return 1;
}

#ifdef __cplusplus
}
#endif

#endif /* SENTINEL_MINIFILTER_PROTOCOL_H */
