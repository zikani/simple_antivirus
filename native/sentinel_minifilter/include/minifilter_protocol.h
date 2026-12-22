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
#define SENTINEL_MF_PROTO_VERSION     2u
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
    SENTINEL_MF_OP_DELETE = 4,
    SENTINEL_MF_OP_PROCESS_CREATE = 5,
    SENTINEL_MF_OP_IMAGE_LOAD = 6,
    SENTINEL_MF_OP_OB_HANDLE_STRIP = 7,
    SENTINEL_MF_OP_REGISTRY_PROTECT = 8,
    SENTINEL_MF_OP_WFP_NETWORK = 9,
    SENTINEL_MF_OP_PROCESS_EXIT = 10,
    SENTINEL_MF_OP_WRITE = 11
} SentinelMfOperation;

typedef enum SentinelMfEventFlags {
    SENTINEL_MF_FLAG_IMAGE_LOAD = 0x20u,
    SENTINEL_MF_FLAG_PROCESS_PROTECT = 0x40u,
    SENTINEL_MF_FLAG_ELAM_VERIFIED = 0x80u,
    SENTINEL_MF_FLAG_WFP_NETWORK = 0x100u,
    SENTINEL_MF_FLAG_AMSI_BUFFER = 0x200u
} SentinelMfEventFlags;

#define SENTINEL_OB_PROCESS_TERMINATE      0x0001u
#define SENTINEL_OB_PROCESS_VM_OPERATION   0x0008u
#define SENTINEL_OB_PROCESS_VM_WRITE       0x0020u
#define SENTINEL_OB_PROCESS_SUSPEND_RESUME 0x0800u
#define SENTINEL_OB_STRIP_MASK \
    (SENTINEL_OB_PROCESS_TERMINATE | SENTINEL_OB_PROCESS_VM_OPERATION | \
     SENTINEL_OB_PROCESS_VM_WRITE | SENTINEL_OB_PROCESS_SUSPEND_RESUME)

#ifndef SENTINEL_MF_ACTION_ENUM_DEFINED
#define SENTINEL_MF_ACTION_ENUM_DEFINED
typedef enum SentinelMfVerdictAction {
    SENTINEL_MF_ACTION_ALLOW = 0,
    SENTINEL_MF_ACTION_AUDIT_LOG = 1,
    SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS = 2
} SentinelMfVerdictAction;
#endif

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
    uint64_t create_time_100ns;
    uint32_t process_id;
    uint32_t parent_process_id;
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

#define SENTINEL_MF_POLICY_CFG_MAGIC  0x5043544Eu /* 'NTCP' */
#ifndef SENTINEL_MF_VERDICT_MAGIC
#define SENTINEL_MF_VERDICT_MAGIC     0x5644544Eu /* 'NTDV' */
#endif

typedef struct SentinelMfPolicyConfigUpdate {
    uint32_t magic;
    uint32_t protocol_version;
    uint32_t policy_version;
    uint32_t active_mode;
    uint32_t decision_deadline_ms;
    uint32_t enforce_known_malicious_only;
} SentinelMfPolicyConfigUpdate;

typedef struct SentinelMfVerdictUpdate {
    uint32_t magic;
    uint32_t reserved;
    uint64_t path_hash;
    SentinelMfPolicyDecision decision;
} SentinelMfVerdictUpdate;

typedef struct SentinelMfVerdictCacheEntry {
    uint32_t valid;
    uint32_t policy_version;
    uint64_t path_hash;
    uint64_t volume_serial;
    uint64_t file_size_bytes;
    uint64_t mtime_ns;
    uint32_t action;
    uint32_t expires_at_tick_ms;
} SentinelMfVerdictCacheEntry;

typedef struct SentinelMfVerdictCache {
    SentinelMfVerdictCacheEntry entries[SENTINEL_MF_POLICY_CACHE_SIZE];
    uint32_t next_slot;
    uint32_t active_policy_version;
    uint64_t pre_create_checks;
    uint64_t pre_create_denies;
    uint64_t cache_hits;
    uint64_t cache_misses;
    uint64_t cache_expiries;
} SentinelMfVerdictCache;

static __inline uint64_t sentinel_mf_hash_utf16_ci(
    const uint16_t* chars,
    uint16_t count
) {
    uint64_t h = 14695981039346656037ULL;
    uint16_t i;
    if (!chars || count == 0u) {
        return 0u;
    }
    for (i = 0u; i < count; ++i) {
        uint16_t c = chars[i];
        if (c >= (uint16_t)'A' && c <= (uint16_t)'Z') {
            c = (uint16_t)(c + 32u);
        }
        h ^= (uint64_t)(c & 0xFFu);
        h *= 1099511628211ULL;
        h ^= (uint64_t)((c >> 8) & 0xFFu);
        h *= 1099511628211ULL;
    }
    return h;
}

static __inline void sentinel_mf_verdict_cache_invalidate_all(
    SentinelMfVerdictCache* cache
) {
    uint32_t i;
    if (!cache) {
        return;
    }
    for (i = 0u; i < SENTINEL_MF_POLICY_CACHE_SIZE; ++i) {
        cache->entries[i].valid = 0u;
    }
}

static __inline void sentinel_mf_verdict_cache_init(
    SentinelMfVerdictCache* cache
) {
    if (!cache) {
        return;
    }
    cache->next_slot = 0u;
    cache->active_policy_version = 1u;
    cache->pre_create_checks = 0u;
    cache->pre_create_denies = 0u;
    cache->cache_hits = 0u;
    cache->cache_misses = 0u;
    cache->cache_expiries = 0u;
    sentinel_mf_verdict_cache_invalidate_all(cache);
}

static __inline int sentinel_mf_apply_policy_config(
    SentinelMfRingBuffer* ring,
    SentinelMfVerdictCache* cache,
    const SentinelMfPolicyConfigUpdate* cfg
) {
    if (!ring || !cache || !cfg) {
        return 0;
    }
    if (cfg->magic != SENTINEL_MF_POLICY_CFG_MAGIC ||
        cfg->protocol_version != SENTINEL_MF_PROTO_VERSION) {
        return 0;
    }
    if (cfg->policy_version == 0u ||
        cfg->policy_version < cache->active_policy_version) {
        return 0;
    }
    if (cfg->active_mode < SENTINEL_MF_MODE_TELEMETRY_ONLY ||
        cfg->active_mode > SENTINEL_MF_MODE_CONTROLLED_ENFORCE) {
        return 0;
    }
    if (cfg->decision_deadline_ms < 10u ||
        cfg->decision_deadline_ms > SENTINEL_MF_MAX_DEADLINE_MS) {
        return 0;
    }
    if (cfg->enforce_known_malicious_only != 1u) {
        return 0;
    }
    ring->metrics.active_mode = cfg->active_mode;
    ring->metrics.decision_deadline_ms = cfg->decision_deadline_ms;
    if (cfg->policy_version != cache->active_policy_version) {
        cache->active_policy_version = cfg->policy_version;
        sentinel_mf_verdict_cache_invalidate_all(cache);
    }
    return 1;
}

static __inline int sentinel_mf_verdict_cache_upsert(
    SentinelMfVerdictCache* cache,
    const SentinelMfVerdictUpdate* upd
) {
    uint32_t i;
    uint32_t slot;
    if (!cache || !upd) {
        return 0;
    }
    if (upd->magic != SENTINEL_MF_VERDICT_MAGIC ||
        upd->decision.protocol_version != SENTINEL_MF_PROTO_VERSION ||
        upd->decision.policy_version < cache->active_policy_version ||
        upd->decision.action > SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS ||
        upd->path_hash == 0u) {
        return 0;
    }
    for (i = 0u; i < SENTINEL_MF_POLICY_CACHE_SIZE; ++i) {
        if (cache->entries[i].valid &&
            cache->entries[i].path_hash == upd->path_hash) {
            slot = i;
            goto store_entry;
        }
    }
    slot = cache->next_slot % SENTINEL_MF_POLICY_CACHE_SIZE;
    cache->next_slot = (cache->next_slot + 1u) % SENTINEL_MF_POLICY_CACHE_SIZE;

store_entry:
    cache->entries[slot].valid = 1u;
    cache->entries[slot].policy_version = upd->decision.policy_version;
    cache->entries[slot].path_hash = upd->path_hash;
    cache->entries[slot].volume_serial = upd->decision.volume_serial;
    cache->entries[slot].file_size_bytes = upd->decision.file_size_bytes;
    cache->entries[slot].mtime_ns = upd->decision.mtime_ns;
    cache->entries[slot].action = upd->decision.action;
    cache->entries[slot].expires_at_tick_ms = upd->decision.expires_at_tick_ms;
    return 1;
}

static __inline SentinelMfVerdictAction sentinel_mf_evaluate_pre_create(
    SentinelMfRingBuffer* ring,
    SentinelMfVerdictCache* cache,
    uint64_t path_hash,
    uint32_t has_identity,
    uint64_t volume_serial,
    uint64_t file_size_bytes,
    uint64_t mtime_ns,
    uint32_t is_reparse_point,
    uint32_t port_connected,
    uint32_t current_tick_ms
) {
    uint32_t i;
    if (!ring || !cache) {
        return SENTINEL_MF_ACTION_ALLOW;
    }
    cache->pre_create_checks += 1u;
    if (ring->metrics.active_mode == SENTINEL_MF_MODE_TELEMETRY_ONLY ||
        is_reparse_point ||
        path_hash == 0u) {
        return SENTINEL_MF_ACTION_ALLOW;
    }
    if (!port_connected) {
        /* Fail open to avoid bricking OS I/O while service is offline or restarting. */
        ring->metrics.timeout_fallbacks += 1u;
        return SENTINEL_MF_ACTION_AUDIT_LOG;
    }
    for (i = 0u; i < SENTINEL_MF_POLICY_CACHE_SIZE; ++i) {
        SentinelMfVerdictCacheEntry* e = &cache->entries[i];
        if (!e->valid || e->path_hash != path_hash) {
            continue;
        }
        if (e->policy_version < cache->active_policy_version ||
            current_tick_ms > e->expires_at_tick_ms) {
            e->valid = 0u;
            cache->cache_expiries += 1u;
            continue;
        }
        if (!has_identity) {
            /* Pre-create has no reliable post-open identity yet; defer denial to post-create. */
            return SENTINEL_MF_ACTION_AUDIT_LOG;
        }
        if ((e->file_size_bytes != 0u && e->file_size_bytes != file_size_bytes) ||
            (e->mtime_ns != 0u && e->mtime_ns != mtime_ns) ||
            (e->volume_serial != 0u && volume_serial != 0u &&
             e->volume_serial != volume_serial)) {
            cache->cache_misses += 1u;
            return SENTINEL_MF_ACTION_AUDIT_LOG;
        }
        cache->cache_hits += 1u;
        if (ring->metrics.active_mode == SENTINEL_MF_MODE_AUDIT_ONLY &&
            e->action == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS) {
            return SENTINEL_MF_ACTION_AUDIT_LOG;
        }
        if (e->action == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS) {
            cache->pre_create_denies += 1u;
        }
        return (SentinelMfVerdictAction)e->action;
    }
    cache->cache_misses += 1u;
    return SENTINEL_MF_ACTION_ALLOW;
}

typedef struct SentinelMfDefenderStats {
    uint64_t process_create_events;
    uint64_t image_load_events;
    uint64_t ob_stripped_attempts;
    uint64_t cm_registry_blocks;
    uint32_t protected_service_pid;
    uint32_t elam_verified;
} SentinelMfDefenderStats;

static __inline void sentinel_mf_defender_stats_init(SentinelMfDefenderStats* stats) {
    if (!stats) {
        return;
    }
    stats->process_create_events = 0u;
    stats->image_load_events = 0u;
    stats->ob_stripped_attempts = 0u;
    stats->cm_registry_blocks = 0u;
    stats->protected_service_pid = 0u;
    stats->elam_verified = 0u;
}

static __inline int sentinel_mf_should_strip_handle_access(
    uint32_t target_is_protected_sentinel_pid,
    uint32_t caller_is_system_or_self,
    uint32_t desired_access,
    uint32_t* out_stripped_access
) {
    uint32_t stripped = desired_access;
    if (out_stripped_access) {
        *out_stripped_access = desired_access;
    }
    if (!target_is_protected_sentinel_pid || caller_is_system_or_self) {
        return 0;
    }
    stripped = desired_access & ~SENTINEL_OB_STRIP_MASK;
    if (out_stripped_access) {
        *out_stripped_access = stripped;
    }
    return stripped != desired_access ? 1 : 0;
}

static __inline int sentinel_mf_utf16_contains_ci(
    const uint16_t* haystack,
    uint16_t haystack_chars,
    const char* ascii_needle
) {
    uint16_t needle_len = 0u;
    uint16_t i;
    if (!haystack || !ascii_needle || haystack_chars == 0u) {
        return 0;
    }
    while (ascii_needle[needle_len] != '\0') {
        needle_len += 1u;
    }
    if (needle_len == 0u || needle_len > haystack_chars) {
        return 0;
    }
    for (i = 0u; i <= (uint16_t)(haystack_chars - needle_len); ++i) {
        uint16_t j;
        int matched = 1;
        for (j = 0u; j < needle_len; ++j) {
            uint16_t hc = haystack[i + j];
            uint16_t nc = (uint16_t)(unsigned char)ascii_needle[j];
            if (hc >= (uint16_t)'A' && hc <= (uint16_t)'Z') {
                hc = (uint16_t)(hc + 32u);
            }
            if (nc >= (uint16_t)'A' && nc <= (uint16_t)'Z') {
                nc = (uint16_t)(nc + 32u);
            }
            if (hc != nc) {
                matched = 0;
                break;
            }
        }
        if (matched) {
            return 1;
        }
    }
    return 0;
}

static __inline int sentinel_mf_is_protected_registry_key(
    const uint16_t* key_utf16,
    uint16_t key_chars
) {
    if (!key_utf16 || key_chars == 0u) {
        return 0;
    }
    if (sentinel_mf_utf16_contains_ci(key_utf16, key_chars, "\\services\\sentinelservice") ||
        sentinel_mf_utf16_contains_ci(key_utf16, key_chars, "\\services\\sentinelminifilter") ||
        sentinel_mf_utf16_contains_ci(key_utf16, key_chars, "\\software\\sentinelsecurity")) {
        return 1;
    }
    return 0;
}

static __inline uint32_t sentinel_mf_verdict_cache_bump_epoch(
    SentinelMfVerdictCache* cache
) {
    if (!cache) {
        return 0u;
    }
    cache->active_policy_version += 1u;
    sentinel_mf_verdict_cache_invalidate_all(cache);
    return cache->active_policy_version;
}

#define SENTINEL_MF_STATUS_QUERY_MAGIC    0x5154534Eu /* 'NTSQ' */
#define SENTINEL_MF_EMERGENCY_AUDIT_MAGIC 0x4B4D454Eu /* 'NEMK' */
#define SENTINEL_MF_PROTECTED_PID_MAGIC   0x4450534Eu /* 'NSPD' */

typedef struct SentinelMfStatusQuery {
    uint32_t magic;
    uint32_t protocol_version;
} SentinelMfStatusQuery;

typedef struct SentinelMfProtectedPidUpdate {
    uint32_t magic;
    uint32_t protocol_version;
    uint32_t protected_service_pid;
    uint32_t reserved;
} SentinelMfProtectedPidUpdate;

typedef struct SentinelMfStatusSnapshot {
    uint32_t protocol_version;
    uint32_t active_policy_version;
    uint32_t active_mode;
    uint32_t decision_deadline_ms;
    uint32_t cb_process;
    uint32_t cb_image;
    uint32_t cb_ob;
    uint32_t cb_cm;
    uint32_t ring_count;
    uint32_t protected_service_pid;
    uint64_t enqueued;
    uint64_t overflow_drops;
    uint64_t port_send_failures;
    uint64_t timeout_fallbacks;
    uint64_t pre_create_checks;
    uint64_t pre_create_denies;
    uint64_t cm_registry_blocks;
    uint64_t ob_stripped_attempts;
} SentinelMfStatusSnapshot;

static __inline int sentinel_mf_is_protected_sentinel_path(
    const uint16_t* path_utf16,
    uint16_t path_chars
) {
    if (!path_utf16 || path_chars == 0u) {
        return 0;
    }
    if (sentinel_mf_utf16_contains_ci(path_utf16, path_chars, "\\sentinel security suite\\") ||
        sentinel_mf_utf16_contains_ci(path_utf16, path_chars, "\\sentinel\\quarantine\\") ||
        sentinel_mf_utf16_contains_ci(path_utf16, path_chars, "\\sentinel_minifilter.sys") ||
        sentinel_mf_utf16_contains_ci(path_utf16, path_chars, "\\sentinelservice.exe") ||
        sentinel_mf_utf16_contains_ci(path_utf16, path_chars, "\\sentinel-service.exe")) {
        return 1;
    }
    return 0;
}

static __inline SentinelMfVerdictAction sentinel_mf_evaluate_tamper_write(
    const SentinelMfRingBuffer* ring,
    uint32_t target_is_protected,
    uint32_t caller_is_self_or_system
) {
    if (!ring || !target_is_protected || caller_is_self_or_system) {
        return SENTINEL_MF_ACTION_ALLOW;
    }
    if (ring->metrics.active_mode == SENTINEL_MF_MODE_CONTROLLED_ENFORCE) {
        return SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS;
    }
    if (ring->metrics.active_mode == SENTINEL_MF_MODE_AUDIT_ONLY) {
        return SENTINEL_MF_ACTION_AUDIT_LOG;
    }
    return SENTINEL_MF_ACTION_ALLOW;
}

static __inline uint32_t sentinel_mf_emergency_revert_audit(
    SentinelMfRingBuffer* ring,
    SentinelMfVerdictCache* cache
) {
    if (!ring || !cache) {
        return 0u;
    }
    ring->metrics.active_mode = SENTINEL_MF_MODE_AUDIT_ONLY;
    return sentinel_mf_verdict_cache_bump_epoch(cache);
}

/*
 * Section 13.2 — Independent enforcement surface controls & offline kill-switch.
 * Additive API preserving SENTINEL_MF_PROTO_VERSION == 2 and all existing struct ABIs.
 */
#define SENTINEL_MF_SURFACE_NONE         0x00u
#define SENTINEL_MF_SURFACE_REGISTRY     0x01u
#define SENTINEL_MF_SURFACE_FILEOPEN     0x02u
#define SENTINEL_MF_SURFACE_TAMPER_WRITE 0x04u
#define SENTINEL_MF_SURFACE_ALL \
    (SENTINEL_MF_SURFACE_REGISTRY | SENTINEL_MF_SURFACE_FILEOPEN | SENTINEL_MF_SURFACE_TAMPER_WRITE)

typedef struct SentinelMfSurfacePolicy {
    uint32_t enabled_surfaces;
    uint32_t kill_switch_active;
    uint32_t policy_version;
    uint32_t decision_deadline_ms;
    uint64_t kill_switch_activations;
    uint64_t hard_allowlist_bypasses;
    uint64_t fail_open_fallbacks;
} SentinelMfSurfacePolicy;

static __inline void sentinel_mf_surface_policy_init(SentinelMfSurfacePolicy* policy) {
    if (!policy) {
        return;
    }
    policy->enabled_surfaces = SENTINEL_MF_SURFACE_NONE;
    policy->kill_switch_active = 0u;
    policy->policy_version = 1u;
    policy->decision_deadline_ms = 75u;
    policy->kill_switch_activations = 0u;
    policy->hard_allowlist_bypasses = 0u;
    policy->fail_open_fallbacks = 0u;
}

static __inline int sentinel_mf_surface_policy_set(
    SentinelMfSurfacePolicy* policy,
    uint32_t surface_mask,
    uint32_t enable,
    uint32_t policy_version
) {
    if (!policy || (surface_mask & ~SENTINEL_MF_SURFACE_ALL) != 0u || surface_mask == 0u) {
        return 0;
    }
    if (policy_version == 0u || policy_version < policy->policy_version) {
        return 0;
    }
    if (enable && policy->kill_switch_active) {
        return 0;
    }
    if (enable) {
        policy->enabled_surfaces |= surface_mask;
    } else {
        policy->enabled_surfaces &= ~surface_mask;
    }
    policy->policy_version = policy_version;
    return 1;
}

static __inline int sentinel_mf_surface_policy_rollback_surface(
    SentinelMfSurfacePolicy* policy,
    SentinelMfVerdictCache* cache,
    uint32_t surface_mask
) {
    if (!policy || (surface_mask & ~SENTINEL_MF_SURFACE_ALL) != 0u || surface_mask == 0u) {
        return 0;
    }
    policy->enabled_surfaces &= ~surface_mask;
    policy->policy_version += 1u;
    if ((surface_mask & SENTINEL_MF_SURFACE_FILEOPEN) != 0u && cache) {
        sentinel_mf_verdict_cache_bump_epoch(cache);
    }
    return 1;
}

static __inline uint32_t sentinel_mf_engage_offline_kill_switch(
    SentinelMfSurfacePolicy* policy,
    SentinelMfRingBuffer* ring,
    SentinelMfVerdictCache* cache
) {
    if (!policy || !ring || !cache) {
        return 0u;
    }
    policy->kill_switch_active = 1u;
    policy->enabled_surfaces = SENTINEL_MF_SURFACE_NONE;
    policy->kill_switch_activations += 1u;
    policy->policy_version += 1u;
    ring->metrics.active_mode = SENTINEL_MF_MODE_TELEMETRY_ONLY;
    return sentinel_mf_verdict_cache_bump_epoch(cache);
}

static __inline int sentinel_mf_is_hard_allowlisted_caller(
    uint32_t caller_pid,
    uint32_t protected_service_pid
) {
    if (caller_pid <= 4u) {
        return 1;
    }
    if (protected_service_pid != 0u && caller_pid == protected_service_pid) {
        return 1;
    }
    return 0;
}

static __inline SentinelMfVerdictAction sentinel_mf_evaluate_surface_decision(
    SentinelMfSurfacePolicy* policy,
    SentinelMfRingBuffer* ring,
    SentinelMfVerdictCache* cache,
    uint32_t surface_flag,
    uint32_t caller_pid,
    uint32_t protected_service_pid,
    uint32_t is_paging_file,
    uint32_t is_protected_path,
    uint64_t path_hash,
    uint32_t has_identity,
    uint64_t volume_serial,
    uint64_t file_size_bytes,
    uint64_t mtime_ns,
    uint32_t is_reparse_point,
    uint32_t port_connected,
    uint32_t service_timed_out,
    uint32_t alloc_failed,
    uint32_t current_tick_ms
) {
    if (!policy || !ring || !cache) {
        return SENTINEL_MF_ACTION_ALLOW;
    }
    if (policy->kill_switch_active ||
        ring->metrics.active_mode == SENTINEL_MF_MODE_TELEMETRY_ONLY) {
        return SENTINEL_MF_ACTION_ALLOW;
    }
    /* Hard allow-list short-circuits before cache consultation. */
    if (is_paging_file ||
        is_reparse_point ||
        sentinel_mf_is_hard_allowlisted_caller(caller_pid, protected_service_pid)) {
        policy->hard_allowlist_bypasses += 1u;
        return SENTINEL_MF_ACTION_ALLOW;
    }
    /* Protect Sentinel's own paths from accidental file-open self-denial. */
    if (surface_flag == SENTINEL_MF_SURFACE_FILEOPEN && is_protected_path) {
        policy->hard_allowlist_bypasses += 1u;
        return SENTINEL_MF_ACTION_ALLOW;
    }
    /* Fault injection / fail-open safety: never deny on outage, timeout, or OOM. */
    if (!port_connected || service_timed_out || alloc_failed) {
        policy->fail_open_fallbacks += 1u;
        ring->metrics.timeout_fallbacks += 1u;
        return SENTINEL_MF_ACTION_AUDIT_LOG;
    }
    /* Independent surface gate: disabled surface downgrades to audit/allow. */
    if ((policy->enabled_surfaces & surface_flag) == 0u) {
        return (ring->metrics.active_mode == SENTINEL_MF_MODE_AUDIT_ONLY)
            ? SENTINEL_MF_ACTION_AUDIT_LOG
            : SENTINEL_MF_ACTION_ALLOW;
    }
    if (surface_flag == SENTINEL_MF_SURFACE_REGISTRY) {
        return (ring->metrics.active_mode == SENTINEL_MF_MODE_CONTROLLED_ENFORCE)
            ? SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS
            : SENTINEL_MF_ACTION_AUDIT_LOG;
    }
    if (surface_flag == SENTINEL_MF_SURFACE_TAMPER_WRITE) {
        return sentinel_mf_evaluate_tamper_write(ring, is_protected_path, 0u);
    }
    if (surface_flag == SENTINEL_MF_SURFACE_FILEOPEN) {
        return sentinel_mf_evaluate_pre_create(
            ring,
            cache,
            path_hash,
            has_identity,
            volume_serial,
            file_size_bytes,
            mtime_ns,
            is_reparse_point,
            port_connected,
            current_tick_ms
        );
    }
    return SENTINEL_MF_ACTION_ALLOW;
}

#define SENTINEL_MF_SURFACE_CFG_MAGIC    0x5346434Eu /* 'NCFS' */
#define SENTINEL_MF_SURFACE_QUERY_MAGIC  0x5346514Eu /* 'NQFS' */

typedef enum SentinelMfSurfaceAction {
    SENTINEL_MF_SURFACE_ACTION_DISABLE = 0,
    SENTINEL_MF_SURFACE_ACTION_ENABLE = 1,
    SENTINEL_MF_SURFACE_ACTION_ROLLBACK = 2,
    SENTINEL_MF_SURFACE_ACTION_KILL_SWITCH = 3
} SentinelMfSurfaceAction;

/* 28 bytes — distinct from 8, 16, 24, and 48 byte message structs */
typedef struct SentinelMfSurfacePolicyUpdate {
    uint32_t magic;
    uint32_t protocol_version;
    uint32_t policy_version;
    uint32_t surface_mask;
    uint32_t action;
    uint32_t flags;
    uint32_t reserved;
} SentinelMfSurfacePolicyUpdate;

/* 12 bytes — distinct from 8, 16, 24, 28, and 48 byte message structs */
typedef struct SentinelMfSurfacePolicyQuery {
    uint32_t magic;
    uint32_t protocol_version;
    uint32_t reserved;
} SentinelMfSurfacePolicyQuery;

/* 48 bytes naturally aligned */
typedef struct SentinelMfSurfaceStatusSnapshot {
    uint32_t protocol_version;
    uint32_t enabled_surfaces;
    uint32_t kill_switch_active;
    uint32_t policy_version;
    uint32_t active_mode;
    uint32_t decision_deadline_ms;
    uint64_t kill_switch_activations;
    uint64_t hard_allowlist_bypasses;
    uint64_t fail_open_fallbacks;
} SentinelMfSurfaceStatusSnapshot;

static __inline int sentinel_mf_apply_surface_command(
    SentinelMfSurfacePolicy* policy,
    SentinelMfRingBuffer* ring,
    SentinelMfVerdictCache* cache,
    const SentinelMfSurfacePolicyUpdate* cmd
) {
    if (!policy || !ring || !cache || !cmd) {
        return 0;
    }
    if (cmd->magic != SENTINEL_MF_SURFACE_CFG_MAGIC ||
        cmd->protocol_version != SENTINEL_MF_PROTO_VERSION ||
        cmd->flags != 0u ||
        cmd->reserved != 0u) {
        return 0;
    }
    if (cmd->action == (uint32_t)SENTINEL_MF_SURFACE_ACTION_KILL_SWITCH) {
        sentinel_mf_engage_offline_kill_switch(policy, ring, cache);
        return 1;
    }
    if (cmd->action == (uint32_t)SENTINEL_MF_SURFACE_ACTION_ROLLBACK) {
        return sentinel_mf_surface_policy_rollback_surface(policy, cache, cmd->surface_mask);
    }
    if (cmd->action == (uint32_t)SENTINEL_MF_SURFACE_ACTION_ENABLE) {
        return sentinel_mf_surface_policy_set(policy, cmd->surface_mask, 1u, cmd->policy_version);
    }
    if (cmd->action == (uint32_t)SENTINEL_MF_SURFACE_ACTION_DISABLE) {
        return sentinel_mf_surface_policy_set(policy, cmd->surface_mask, 0u, cmd->policy_version);
    }
    return 0;
}

static __inline void sentinel_mf_fill_surface_status(
    const SentinelMfSurfacePolicy* policy,
    const SentinelMfRingBuffer* ring,
    SentinelMfSurfaceStatusSnapshot* out_snap
) {
    if (!policy || !ring || !out_snap) {
        return;
    }
    out_snap->protocol_version = SENTINEL_MF_PROTO_VERSION;
    out_snap->enabled_surfaces = policy->enabled_surfaces;
    out_snap->kill_switch_active = policy->kill_switch_active;
    out_snap->policy_version = policy->policy_version;
    out_snap->active_mode = ring->metrics.active_mode;
    out_snap->decision_deadline_ms = policy->decision_deadline_ms;
    out_snap->kill_switch_activations = policy->kill_switch_activations;
    out_snap->hard_allowlist_bypasses = policy->hard_allowlist_bypasses;
    out_snap->fail_open_fallbacks = policy->fail_open_fallbacks;
}

#ifdef __cplusplus
}
#endif

#endif /* SENTINEL_MINIFILTER_PROTOCOL_H */
