#include "minifilter_protocol.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TEST_CHECK(cond)                                                     \
    do {                                                                     \
        if (!(cond)) {                                                       \
            fprintf(stderr, "Assertion failed at %s:%d: %s\n",               \
                    __FILE__, __LINE__, #cond);                              \
            exit(1);                                                         \
        }                                                                    \
    } while (0)

static void test_ring_buffer_bounds_and_overflow_accounting(void) {
    SentinelMfRingBuffer ring;
    SentinelMfEventRecord rec;
    SentinelMfEventRecord out;
    uint32_t i;

    sentinel_mf_ring_init(&ring);
    memset(&rec, 0, sizeof(rec));
    rec.magic = SENTINEL_MF_PROTO_MAGIC;
    rec.protocol_version = SENTINEL_MF_PROTO_VERSION;
    rec.operation = SENTINEL_MF_OP_CREATE;
    rec.path_chars = 10u;

    for (i = 0u; i < SENTINEL_MF_RING_CAPACITY; ++i) {
        TEST_CHECK(sentinel_mf_ring_push(&ring, &rec) == 1);
    }
    TEST_CHECK(ring.metrics.enqueued == SENTINEL_MF_RING_CAPACITY);

    /* Overflow does not corrupt memory and increments explicit counter */
    TEST_CHECK(sentinel_mf_ring_push(&ring, &rec) == 0);
    TEST_CHECK(ring.metrics.overflow_drops == 1u);

    /* Reject malformed magic or version */
    rec.protocol_version = 99u;
    TEST_CHECK(sentinel_mf_ring_push(&ring, &rec) == 0);

    TEST_CHECK(sentinel_mf_ring_pop(&ring, &out) == 1);
    TEST_CHECK(out.magic == SENTINEL_MF_PROTO_MAGIC);
}

static void test_deadline_timeout_and_audit_mode_fallback(void) {
    SentinelMfRingBuffer ring;
    SentinelMfPolicyDecision deny_decision;

    sentinel_mf_ring_init(&ring);
    deny_decision.protocol_version = SENTINEL_MF_PROTO_VERSION;
    deny_decision.policy_version = 2u;
    deny_decision.action = SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS;
    deny_decision.expires_at_tick_ms = 5000u;

    /* Telemetry-only always allows */
    ring.metrics.active_mode = SENTINEL_MF_MODE_TELEMETRY_ONLY;
    TEST_CHECK(sentinel_mf_evaluate_fallback(&ring, 1u, 0u, &deny_decision, 100u) == SENTINEL_MF_ACTION_ALLOW);

    /* Audit-only downgrades DENY -> AUDIT_LOG */
    ring.metrics.active_mode = SENTINEL_MF_MODE_AUDIT_ONLY;
    TEST_CHECK(sentinel_mf_evaluate_fallback(&ring, 1u, 0u, &deny_decision, 100u) == SENTINEL_MF_ACTION_AUDIT_LOG);

    /* Controlled-enforce honors cached deny within TTL, falls back on timeout/disconnect */
    ring.metrics.active_mode = SENTINEL_MF_MODE_CONTROLLED_ENFORCE;
    TEST_CHECK(sentinel_mf_evaluate_fallback(&ring, 1u, 0u, &deny_decision, 100u) == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS);
    TEST_CHECK(sentinel_mf_evaluate_fallback(&ring, 1u, 1u, &deny_decision, 100u) == SENTINEL_MF_ACTION_AUDIT_LOG);
    TEST_CHECK(sentinel_mf_evaluate_fallback(&ring, 0u, 0u, &deny_decision, 100u) == SENTINEL_MF_ACTION_AUDIT_LOG);
    TEST_CHECK(ring.metrics.timeout_fallbacks == 2u);
}

static void test_connect_context_validation_and_wraparound_stress(void) {
    SentinelMfConnectContext ctx;
    SentinelMfRingBuffer ring;
    SentinelMfEventRecord rec;
    SentinelMfEventRecord out;
    uint32_t i;

    ctx.magic = SENTINEL_MF_CONNECT_MAGIC;
    ctx.protocol_version = SENTINEL_MF_PROTO_VERSION;
    TEST_CHECK(sentinel_mf_validate_connect_context(&ctx, (uint32_t)sizeof(ctx)) == 1);
    TEST_CHECK(sentinel_mf_validate_connect_context(NULL, (uint32_t)sizeof(ctx)) == 0);
    TEST_CHECK(sentinel_mf_validate_connect_context(&ctx, 2u) == 0);

    ctx.magic = 0xDEADBEEFu;
    TEST_CHECK(sentinel_mf_validate_connect_context(&ctx, (uint32_t)sizeof(ctx)) == 0);
    ctx.magic = SENTINEL_MF_CONNECT_MAGIC;
    ctx.protocol_version = 99u;
    TEST_CHECK(sentinel_mf_validate_connect_context(&ctx, (uint32_t)sizeof(ctx)) == 0);

    /* Multi-round ring wraparound stress + crash-recovery drain */
    sentinel_mf_ring_init(&ring);
    memset(&rec, 0, sizeof(rec));
    rec.magic = SENTINEL_MF_PROTO_MAGIC;
    rec.protocol_version = SENTINEL_MF_PROTO_VERSION;
    rec.operation = SENTINEL_MF_OP_CLEANUP_MODIFIED;
    rec.path_chars = 16u;

    for (i = 0u; i < SENTINEL_MF_RING_CAPACITY * 4u; ++i) {
        rec.process_id = i + 1u;
        TEST_CHECK(sentinel_mf_ring_push(&ring, &rec) == 1);
        TEST_CHECK(sentinel_mf_ring_pop(&ring, &out) == 1);
        TEST_CHECK(out.process_id == i + 1u);
    }
    TEST_CHECK(ring.count == 0u);
    TEST_CHECK(ring.metrics.enqueued == SENTINEL_MF_RING_CAPACITY * 4u);
    TEST_CHECK(ring.metrics.overflow_drops == 0u);
}

static void test_pre_create_verdict_cache_enforcement_and_fail_open(void) {
    SentinelMfRingBuffer ring;
    SentinelMfVerdictCache cache;
    SentinelMfPolicyConfigUpdate cfg;
    SentinelMfVerdictUpdate upd;
    const uint16_t path_upper[10] = { 'C', ':', '\\', 'E', 'V', 'I', 'L', '.', 'E', 'X' };
    const uint16_t path_lower[10] = { 'c', ':', '\\', 'e', 'v', 'i', 'l', '.', 'e', 'x' };
    uint64_t h_upper;
    uint64_t h_lower;

    sentinel_mf_ring_init(&ring);
    sentinel_mf_verdict_cache_init(&cache);

    h_upper = sentinel_mf_hash_utf16_ci(path_upper, 10u);
    h_lower = sentinel_mf_hash_utf16_ci(path_lower, 10u);
    TEST_CHECK(h_upper != 0u);
    TEST_CHECK(h_upper == h_lower);

    memset(&cfg, 0, sizeof(cfg));
    cfg.magic = SENTINEL_MF_POLICY_CFG_MAGIC;
    cfg.protocol_version = SENTINEL_MF_PROTO_VERSION;
    cfg.policy_version = 2u;
    cfg.active_mode = SENTINEL_MF_MODE_CONTROLLED_ENFORCE;
    cfg.decision_deadline_ms = 75u;
    cfg.enforce_known_malicious_only = 1u;
    TEST_CHECK(sentinel_mf_apply_policy_config(&ring, &cache, &cfg) == 1);

    /* Reject policy rollback */
    cfg.policy_version = 1u;
    TEST_CHECK(sentinel_mf_apply_policy_config(&ring, &cache, &cfg) == 0);

    memset(&upd, 0, sizeof(upd));
    upd.magic = SENTINEL_MF_VERDICT_MAGIC;
    upd.path_hash = h_upper;
    upd.decision.protocol_version = SENTINEL_MF_PROTO_VERSION;
    upd.decision.policy_version = 2u;
    upd.decision.volume_serial = 0x100u;
    upd.decision.file_size_bytes = 68u;
    upd.decision.mtime_ns = 9999u;
    upd.decision.action = SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS;
    upd.decision.expires_at_tick_ms = 5000u;
    TEST_CHECK(sentinel_mf_verdict_cache_upsert(&cache, &upd) == 1);

    /* ControlledEnforce denies matching cached known-malicious verdict within TTL */
    TEST_CHECK(
        sentinel_mf_evaluate_pre_create(&ring, &cache, h_lower, 1u, 0x100u, 68u, 9999u, 0u, 1u, 1000u)
        == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS
    );
    TEST_CHECK(cache.pre_create_denies == 1u);

    /* Identity mismatch fails open to AUDIT_LOG rather than blocking updated file */
    TEST_CHECK(
        sentinel_mf_evaluate_pre_create(&ring, &cache, h_lower, 1u, 0x100u, 128u, 9999u, 0u, 1u, 1000u)
        == SENTINEL_MF_ACTION_AUDIT_LOG
    );

    /* Disconnected port fails open without deadlock */
    TEST_CHECK(
        sentinel_mf_evaluate_pre_create(&ring, &cache, h_lower, 0u, 0u, 0u, 0u, 0u, 0u, 1000u)
        == SENTINEL_MF_ACTION_AUDIT_LOG
    );

    /* Reparse points never blocked in pre-create */
    TEST_CHECK(
        sentinel_mf_evaluate_pre_create(&ring, &cache, h_lower, 0u, 0u, 0u, 0u, 1u, 1u, 1000u)
        == SENTINEL_MF_ACTION_ALLOW
    );

    /* AuditOnly downgrades cached deny -> AUDIT_LOG */
    ring.metrics.active_mode = SENTINEL_MF_MODE_AUDIT_ONLY;
    TEST_CHECK(
        sentinel_mf_evaluate_pre_create(&ring, &cache, h_lower, 0u, 0u, 0u, 0u, 0u, 1u, 1000u)
        == SENTINEL_MF_ACTION_AUDIT_LOG
    );

    /* Expired entry invalidates cleanly */
    ring.metrics.active_mode = SENTINEL_MF_MODE_CONTROLLED_ENFORCE;
    TEST_CHECK(
        sentinel_mf_evaluate_pre_create(&ring, &cache, h_lower, 0u, 0u, 0u, 0u, 0u, 1u, 6000u)
        == SENTINEL_MF_ACTION_ALLOW
    );
    TEST_CHECK(cache.cache_expiries == 1u);
}

int main(void) {
    test_ring_buffer_bounds_and_overflow_accounting();
    test_deadline_timeout_and_audit_mode_fallback();
    test_connect_context_validation_and_wraparound_stress();
    test_pre_create_verdict_cache_enforcement_and_fail_open();
    printf("All minifilter contract tests passed.\n");
    return 0;
}
