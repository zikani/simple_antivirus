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

static void test_defender_parity_ob_strip_registry_guard_and_cache_epoch(void) {
    SentinelMfRingBuffer ring;
    SentinelMfVerdictCache cache;
    SentinelMfDefenderStats stats;
    SentinelMfVerdictUpdate upd;
    uint32_t stripped = 0u;
    const uint16_t protected_reg[] = {
        '\\', 'R', 'E', 'G', 'I', 'S', 'T', 'R', 'Y', '\\', 'M', 'A', 'C', 'H', 'I', 'N', 'E',
        '\\', 'S', 'Y', 'S', 'T', 'E', 'M', '\\', 'C', 'u', 'r', 'r', 'e', 'n', 't', 'C', 'o',
        'n', 't', 'r', 'o', 'l', 'S', 'e', 't', '\\', 'S', 'e', 'r', 'v', 'i', 'c', 'e', 's',
        '\\', 'S', 'e', 'n', 't', 'i', 'n', 'e', 'l', 'S', 'e', 'r', 'v', 'i', 'c', 'e'
    };
    const uint16_t regular_reg[] = {
        '\\', 'S', 'O', 'F', 'T', 'W', 'A', 'R', 'E', '\\', 'E', 'x', 'a', 'm', 'p', 'l', 'e'
    };

    sentinel_mf_defender_stats_init(&stats);
    TEST_CHECK(stats.process_create_events == 0u);

    /* Untrusted caller trying to terminate or VM_WRITE protected Sentinel process gets stripped */
    TEST_CHECK(
        sentinel_mf_should_strip_handle_access(
            1u,
            0u,
            SENTINEL_OB_PROCESS_TERMINATE | SENTINEL_OB_PROCESS_VM_WRITE | 0x0400u,
            &stripped
        ) == 1
    );
    TEST_CHECK((stripped & SENTINEL_OB_STRIP_MASK) == 0u);
    TEST_CHECK((stripped & 0x0400u) == 0x0400u); /* QUERY_INFORMATION preserved */

    /* SYSTEM or self callers are allowed without stripping */
    TEST_CHECK(
        sentinel_mf_should_strip_handle_access(
            1u,
            1u,
            SENTINEL_OB_PROCESS_TERMINATE | SENTINEL_OB_PROCESS_VM_WRITE,
            &stripped
        ) == 0
    );
    TEST_CHECK((stripped & SENTINEL_OB_PROCESS_TERMINATE) == SENTINEL_OB_PROCESS_TERMINATE);

    /* Registry protection catches case-insensitive Sentinel keys only */
    TEST_CHECK(
        sentinel_mf_is_protected_registry_key(
            protected_reg,
            (uint16_t)(sizeof(protected_reg) / sizeof(protected_reg[0]))
        ) == 1
    );
    TEST_CHECK(
        sentinel_mf_is_protected_registry_key(
            regular_reg,
            (uint16_t)(sizeof(regular_reg) / sizeof(regular_reg[0]))
        ) == 0
    );

    /* Epoch bump invalidates previously cached verdicts */
    sentinel_mf_ring_init(&ring);
    sentinel_mf_verdict_cache_init(&cache);
    ring.metrics.active_mode = SENTINEL_MF_MODE_CONTROLLED_ENFORCE;
    memset(&upd, 0, sizeof(upd));
    upd.magic = SENTINEL_MF_VERDICT_MAGIC;
    upd.path_hash = 0xCAFEBABEULL;
    upd.decision.protocol_version = SENTINEL_MF_PROTO_VERSION;
    upd.decision.policy_version = 1u;
    upd.decision.volume_serial = 0x200u;
    upd.decision.file_size_bytes = 68u;
    upd.decision.mtime_ns = 12345u;
    upd.decision.action = SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS;
    upd.decision.expires_at_tick_ms = 50000u;
    TEST_CHECK(sentinel_mf_verdict_cache_upsert(&cache, &upd) == 1);
    TEST_CHECK(
        sentinel_mf_evaluate_pre_create(&ring, &cache, 0xCAFEBABEULL, 1u, 0x200u, 68u, 12345u, 0u, 1u, 100u)
        == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS
    );
    TEST_CHECK(sentinel_mf_verdict_cache_bump_epoch(&cache) == 2u);
    TEST_CHECK(
        sentinel_mf_evaluate_pre_create(&ring, &cache, 0xCAFEBABEULL, 1u, 0x200u, 68u, 12345u, 0u, 1u, 100u)
        == SENTINEL_MF_ACTION_ALLOW
    );
}

static void test_tamper_write_and_emergency_audit_revert(void) {
    SentinelMfRingBuffer ring;
    SentinelMfVerdictCache cache;
    const uint16_t prot_path[] = {
        'C', ':', '\\', 'P', 'r', 'o', 'g', 'r', 'a', 'm', ' ', 'F', 'i', 'l', 'e', 's',
        '\\', 'S', 'e', 'n', 't', 'i', 'n', 'e', 'l', ' ', 'S', 'e', 'c', 'u', 'r', 'i', 't', 'y', ' ',
        'S', 'u', 'i', 't', 'e', '\\', 'S', 'e', 'n', 't', 'i', 'n', 'e', 'l', '.', 'e', 'x', 'e'
    };
    const uint16_t other_path[] = {
        'C', ':', '\\', 'U', 's', 'e', 'r', 's', '\\', 'a', '.', 't', 'x', 't'
    };

    TEST_CHECK(
        sentinel_mf_is_protected_sentinel_path(
            prot_path, (uint16_t)(sizeof(prot_path) / sizeof(prot_path[0]))
        ) == 1
    );
    TEST_CHECK(
        sentinel_mf_is_protected_sentinel_path(
            other_path, (uint16_t)(sizeof(other_path) / sizeof(other_path[0]))
        ) == 0
    );

    sentinel_mf_ring_init(&ring);
    sentinel_mf_verdict_cache_init(&cache);
    ring.metrics.active_mode = SENTINEL_MF_MODE_AUDIT_ONLY;
    TEST_CHECK(sentinel_mf_evaluate_tamper_write(&ring, 1u, 0u) == SENTINEL_MF_ACTION_AUDIT_LOG);

    ring.metrics.active_mode = SENTINEL_MF_MODE_CONTROLLED_ENFORCE;
    TEST_CHECK(sentinel_mf_evaluate_tamper_write(&ring, 1u, 0u) == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS);
    TEST_CHECK(sentinel_mf_evaluate_tamper_write(&ring, 1u, 1u) == SENTINEL_MF_ACTION_ALLOW);

    TEST_CHECK(sentinel_mf_emergency_revert_audit(&ring, &cache) == 2u);
    TEST_CHECK(ring.metrics.active_mode == SENTINEL_MF_MODE_AUDIT_ONLY);
    TEST_CHECK(sentinel_mf_evaluate_tamper_write(&ring, 1u, 0u) == SENTINEL_MF_ACTION_AUDIT_LOG);
}

static void test_independent_surfaces_kill_switch_and_fault_injection(void) {
    SentinelMfSurfacePolicy policy;
    SentinelMfRingBuffer ring;
    SentinelMfVerdictCache cache;
    SentinelMfVerdictUpdate upd;

    sentinel_mf_surface_policy_init(&policy);
    sentinel_mf_ring_init(&ring);
    sentinel_mf_verdict_cache_init(&cache);

    /* Defaults are strictly telemetry-only with zero enforcement surfaces enabled */
    TEST_CHECK(policy.enabled_surfaces == SENTINEL_MF_SURFACE_NONE);
    TEST_CHECK(policy.kill_switch_active == 0u);
    TEST_CHECK(ring.metrics.active_mode == SENTINEL_MF_MODE_TELEMETRY_ONLY);

    /* Enable REGISTRY and FILEOPEN independently */
    TEST_CHECK(sentinel_mf_surface_policy_set(&policy, SENTINEL_MF_SURFACE_REGISTRY, 1u, 2u) == 1);
    TEST_CHECK(sentinel_mf_surface_policy_set(&policy, SENTINEL_MF_SURFACE_FILEOPEN, 1u, 3u) == 1);
    /* Reject policy version rollback */
    TEST_CHECK(sentinel_mf_surface_policy_set(&policy, SENTINEL_MF_SURFACE_FILEOPEN, 0u, 2u) == 0);
    /* Reject unknown surface bit */
    TEST_CHECK(sentinel_mf_surface_policy_set(&policy, 0x80u, 1u, 4u) == 0);

    ring.metrics.active_mode = SENTINEL_MF_MODE_CONTROLLED_ENFORCE;
    memset(&upd, 0, sizeof(upd));
    upd.magic = SENTINEL_MF_VERDICT_MAGIC;
    upd.path_hash = 0x1234ABCDULL;
    upd.decision.protocol_version = SENTINEL_MF_PROTO_VERSION;
    upd.decision.policy_version = 1u;
    upd.decision.volume_serial = 0x42u;
    upd.decision.file_size_bytes = 68u;
    upd.decision.mtime_ns = 7777u;
    upd.decision.action = SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS;
    upd.decision.expires_at_tick_ms = 50000u;
    TEST_CHECK(sentinel_mf_verdict_cache_upsert(&cache, &upd) == 1);

    /* Matching known-malicious fileopen denied when FILEOPEN surface is active */
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            1000u, 2000u, 0u, 0u, 0x1234ABCDULL, 1u, 0x42u, 68u, 7777u,
            0u, 1u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS
    );

    /* Hard allow-list short-circuits PID <= 4, protected service PID, paging file, reparse, protected path */
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            4u, 2000u, 0u, 0u, 0x1234ABCDULL, 1u, 0x42u, 68u, 7777u,
            0u, 1u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_ALLOW
    );
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            2000u, 2000u, 0u, 0u, 0x1234ABCDULL, 1u, 0x42u, 68u, 7777u,
            0u, 1u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_ALLOW
    );
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            1000u, 2000u, 1u, 0u, 0x1234ABCDULL, 1u, 0x42u, 68u, 7777u,
            0u, 1u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_ALLOW
    );
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            1000u, 2000u, 0u, 1u, 0x1234ABCDULL, 1u, 0x42u, 68u, 7777u,
            0u, 1u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_ALLOW
    );
    TEST_CHECK(policy.hard_allowlist_bypasses == 4u);

    /* Fail-open fault injection: disconnect, timeout, and allocation failure all return AUDIT_LOG */
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            1000u, 2000u, 0u, 0u, 0x1234ABCDULL, 1u, 0x42u, 68u, 7777u,
            0u, 0u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_AUDIT_LOG
    );
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            1000u, 2000u, 0u, 0u, 0x1234ABCDULL, 1u, 0x42u, 68u, 7777u,
            0u, 1u, 1u, 0u, 100u
        ) == SENTINEL_MF_ACTION_AUDIT_LOG
    );
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            1000u, 2000u, 0u, 0u, 0x1234ABCDULL, 1u, 0x42u, 68u, 7777u,
            0u, 1u, 0u, 1u, 100u
        ) == SENTINEL_MF_ACTION_AUDIT_LOG
    );
    TEST_CHECK(policy.fail_open_fallbacks == 3u);

    /* Rolling back FILEOPEN bumps cache epoch and does NOT disable REGISTRY protection */
    TEST_CHECK(sentinel_mf_surface_policy_rollback_surface(&policy, &cache, SENTINEL_MF_SURFACE_FILEOPEN) == 1);
    TEST_CHECK((policy.enabled_surfaces & SENTINEL_MF_SURFACE_FILEOPEN) == 0u);
    TEST_CHECK((policy.enabled_surfaces & SENTINEL_MF_SURFACE_REGISTRY) != 0u);
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_REGISTRY,
            1000u, 2000u, 0u, 1u, 0u, 0u, 0u, 0u, 0u,
            0u, 1u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS
    );

    /* Offline kill-switch forces TELEMETRY_ONLY, clears all surfaces, and blocks re-enable */
    TEST_CHECK(sentinel_mf_engage_offline_kill_switch(&policy, &ring, &cache) == 3u);
    TEST_CHECK(policy.kill_switch_active == 1u);
    TEST_CHECK(policy.enabled_surfaces == SENTINEL_MF_SURFACE_NONE);
    TEST_CHECK(ring.metrics.active_mode == SENTINEL_MF_MODE_TELEMETRY_ONLY);
    TEST_CHECK(sentinel_mf_surface_policy_set(&policy, SENTINEL_MF_SURFACE_REGISTRY, 1u, 99u) == 0);
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_REGISTRY,
            1000u, 2000u, 0u, 1u, 0u, 0u, 0u, 0u, 0u,
            0u, 1u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_ALLOW
    );

    /* Null pointers fail open to ALLOW */
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            NULL, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            1000u, 2000u, 0u, 0u, 0x1234ABCDULL, 1u, 0x42u, 68u, 7777u,
            0u, 1u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_ALLOW
    );
}

static void test_surface_command_dispatcher_and_wire_sizes(void) {
    SentinelMfSurfacePolicy policy;
    SentinelMfRingBuffer ring;
    SentinelMfVerdictCache cache;
    SentinelMfSurfacePolicyUpdate cmd;
    SentinelMfSurfaceStatusSnapshot snap;

    /* Ensure zero sizeof collisions with existing port messages (8, 16, 24, 48) */
    TEST_CHECK(sizeof(SentinelMfSurfacePolicyUpdate) == 28u);
    TEST_CHECK(sizeof(SentinelMfSurfacePolicyQuery) == 12u);
    TEST_CHECK(sizeof(SentinelMfSurfaceStatusSnapshot) == 48u);

    sentinel_mf_surface_policy_init(&policy);
    sentinel_mf_ring_init(&ring);
    sentinel_mf_verdict_cache_init(&cache);
    ring.metrics.active_mode = SENTINEL_MF_MODE_CONTROLLED_ENFORCE;

    memset(&cmd, 0, sizeof(cmd));
    cmd.magic = SENTINEL_MF_SURFACE_CFG_MAGIC;
    cmd.protocol_version = SENTINEL_MF_PROTO_VERSION;
    cmd.policy_version = 2u;
    cmd.surface_mask = SENTINEL_MF_SURFACE_TAMPER_WRITE | SENTINEL_MF_SURFACE_REGISTRY;
    cmd.action = SENTINEL_MF_SURFACE_ACTION_ENABLE;
    TEST_CHECK(sentinel_mf_apply_surface_command(&policy, &ring, &cache, &cmd) == 1);
    TEST_CHECK(policy.enabled_surfaces == (SENTINEL_MF_SURFACE_TAMPER_WRITE | SENTINEL_MF_SURFACE_REGISTRY));

    /* Reject bad magic, nonzero flags/reserved, rollback policy version, unknown action */
    cmd.magic = 0xDEADBEEFu;
    TEST_CHECK(sentinel_mf_apply_surface_command(&policy, &ring, &cache, &cmd) == 0);
    cmd.magic = SENTINEL_MF_SURFACE_CFG_MAGIC;
    cmd.flags = 1u;
    TEST_CHECK(sentinel_mf_apply_surface_command(&policy, &ring, &cache, &cmd) == 0);
    cmd.flags = 0u;
    cmd.reserved = 1u;
    TEST_CHECK(sentinel_mf_apply_surface_command(&policy, &ring, &cache, &cmd) == 0);
    cmd.reserved = 0u;
    cmd.policy_version = 1u;
    TEST_CHECK(sentinel_mf_apply_surface_command(&policy, &ring, &cache, &cmd) == 0);
    cmd.policy_version = 3u;
    cmd.action = 99u;
    TEST_CHECK(sentinel_mf_apply_surface_command(&policy, &ring, &cache, &cmd) == 0);

    /* Rollback single surface leaves other surface enabled */
    cmd.surface_mask = SENTINEL_MF_SURFACE_TAMPER_WRITE;
    cmd.action = SENTINEL_MF_SURFACE_ACTION_ROLLBACK;
    TEST_CHECK(sentinel_mf_apply_surface_command(&policy, &ring, &cache, &cmd) == 1);
    TEST_CHECK(policy.enabled_surfaces == SENTINEL_MF_SURFACE_REGISTRY);

    /* Offline kill-switch clears all surfaces and forces telemetry-only */
    cmd.action = SENTINEL_MF_SURFACE_ACTION_KILL_SWITCH;
    cmd.surface_mask = 0u;
    TEST_CHECK(sentinel_mf_apply_surface_command(&policy, &ring, &cache, &cmd) == 1);
    memset(&snap, 0, sizeof(snap));
    sentinel_mf_fill_surface_status(&policy, &ring, &snap);
    TEST_CHECK(snap.protocol_version == SENTINEL_MF_PROTO_VERSION);
    TEST_CHECK(snap.enabled_surfaces == SENTINEL_MF_SURFACE_NONE);
    TEST_CHECK(snap.kill_switch_active == 1u);
    TEST_CHECK(snap.active_mode == SENTINEL_MF_MODE_TELEMETRY_ONLY);
    TEST_CHECK(snap.kill_switch_activations == 1u);

    /* Cannot re-enable after kill-switch */
    cmd.action = SENTINEL_MF_SURFACE_ACTION_ENABLE;
    cmd.surface_mask = SENTINEL_MF_SURFACE_REGISTRY;
    cmd.policy_version = 99u;
    TEST_CHECK(sentinel_mf_apply_surface_command(&policy, &ring, &cache, &cmd) == 0);
}

static void test_disconnect_kill_switch_and_cold_cache_fault_injection(void) {
    SentinelMfSurfacePolicy policy;
    SentinelMfRingBuffer ring;
    SentinelMfVerdictCache cache;
    SentinelMfVerdictUpdate upd;
    SentinelMfEventRecord rec;
    uint32_t i;

    sentinel_mf_surface_policy_init(&policy);
    sentinel_mf_ring_init(&ring);
    sentinel_mf_verdict_cache_init(&cache);

    /* Enable all 3 surfaces independently in controlled-enforce mode */
    TEST_CHECK(sentinel_mf_surface_policy_set(&policy, SENTINEL_MF_SURFACE_FILEOPEN, 1u, 2u) == 1);
    TEST_CHECK(sentinel_mf_surface_policy_set(&policy, SENTINEL_MF_SURFACE_TAMPER_WRITE, 1u, 3u) == 1);
    TEST_CHECK(sentinel_mf_surface_policy_set(&policy, SENTINEL_MF_SURFACE_REGISTRY, 1u, 4u) == 1);
    ring.metrics.active_mode = SENTINEL_MF_MODE_CONTROLLED_ENFORCE;

    /* Cold verdict cache returns ALLOW (never stale DENY) */
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            1000u, 2000u, 0u, 0u, 0xABCDEF01ULL, 1u, 0x10u, 64u, 555u,
            0u, 1u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_ALLOW
    );

    /* Seed a known-malicious verdict */
    memset(&upd, 0, sizeof(upd));
    upd.magic = SENTINEL_MF_VERDICT_MAGIC;
    upd.path_hash = 0xABCDEF01ULL;
    upd.decision.protocol_version = SENTINEL_MF_PROTO_VERSION;
    upd.decision.policy_version = 1u;
    upd.decision.volume_serial = 0x10u;
    upd.decision.file_size_bytes = 64u;
    upd.decision.mtime_ns = 555u;
    upd.decision.action = SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS;
    upd.decision.expires_at_tick_ms = 5000u;
    TEST_CHECK(sentinel_mf_verdict_cache_upsert(&cache, &upd) == 1);

    /* Port disconnect during active enforcement fails open to AUDIT_LOG across all 3 surfaces */
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            1000u, 2000u, 0u, 0u, 0xABCDEF01ULL, 1u, 0x10u, 64u, 555u,
            0u, 0u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_AUDIT_LOG
    );
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_TAMPER_WRITE,
            1000u, 2000u, 0u, 1u, 0u, 0u, 0u, 0u, 0u,
            0u, 0u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_AUDIT_LOG
    );
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_REGISTRY,
            1000u, 2000u, 0u, 1u, 0u, 0u, 0u, 0u, 0u,
            0u, 0u, 0u, 0u, 100u
        ) == SENTINEL_MF_ACTION_AUDIT_LOG
    );
    TEST_CHECK(policy.fail_open_fallbacks == 3u);

    /* Expired verdict cache entry fails open to ALLOW even when connected */
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            1000u, 2000u, 0u, 0u, 0xABCDEF01ULL, 1u, 0x10u, 64u, 555u,
            0u, 1u, 0u, 0u, 6000u
        ) == SENTINEL_MF_ACTION_ALLOW
    );
    TEST_CHECK(cache.cache_expiries == 1u);

    /* Re-seed and verify kill-switch overrides all 3 surfaces immediately */
    upd.decision.expires_at_tick_ms = 9000u;
    TEST_CHECK(sentinel_mf_verdict_cache_upsert(&cache, &upd) == 1);
    TEST_CHECK(sentinel_mf_engage_offline_kill_switch(&policy, &ring, &cache) == 2u);
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_FILEOPEN,
            1000u, 2000u, 0u, 0u, 0xABCDEF01ULL, 1u, 0x10u, 64u, 555u,
            0u, 1u, 0u, 0u, 1000u
        ) == SENTINEL_MF_ACTION_ALLOW
    );
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_TAMPER_WRITE,
            1000u, 2000u, 0u, 1u, 0u, 0u, 0u, 0u, 0u,
            0u, 1u, 0u, 0u, 1000u
        ) == SENTINEL_MF_ACTION_ALLOW
    );
    TEST_CHECK(
        sentinel_mf_evaluate_surface_decision(
            &policy, &ring, &cache, SENTINEL_MF_SURFACE_REGISTRY,
            1000u, 2000u, 0u, 1u, 0u, 0u, 0u, 0u, 0u,
            0u, 1u, 0u, 0u, 1000u
        ) == SENTINEL_MF_ACTION_ALLOW
    );

    /* Ring overflow under repeated wraparound accounts accurately without corruption */
    memset(&rec, 0, sizeof(rec));
    rec.magic = SENTINEL_MF_PROTO_MAGIC;
    rec.protocol_version = SENTINEL_MF_PROTO_VERSION;
    rec.operation = SENTINEL_MF_OP_CREATE;
    for (i = 0u; i < SENTINEL_MF_RING_CAPACITY + 5u; ++i) {
        (void)sentinel_mf_ring_push(&ring, &rec);
    }
    TEST_CHECK(ring.count == SENTINEL_MF_RING_CAPACITY);
    TEST_CHECK(ring.metrics.overflow_drops == 5u);

    /* NULL pointer defensive guards */
    TEST_CHECK(sentinel_mf_ring_push(NULL, &rec) == 0);
    TEST_CHECK(sentinel_mf_ring_push(&ring, NULL) == 0);
    TEST_CHECK(sentinel_mf_ring_pop(NULL, &rec) == 0);
    TEST_CHECK(sentinel_mf_ring_pop(&ring, NULL) == 0);
    TEST_CHECK(sentinel_mf_verdict_cache_upsert(NULL, &upd) == 0);
    TEST_CHECK(sentinel_mf_verdict_cache_upsert(&cache, NULL) == 0);
    TEST_CHECK(sentinel_mf_apply_surface_command(NULL, &ring, &cache, NULL) == 0);
}

int main(void) {
    test_ring_buffer_bounds_and_overflow_accounting();
    test_deadline_timeout_and_audit_mode_fallback();
    test_connect_context_validation_and_wraparound_stress();
    test_pre_create_verdict_cache_enforcement_and_fail_open();
    test_defender_parity_ob_strip_registry_guard_and_cache_epoch();
    test_tamper_write_and_emergency_audit_revert();
    test_independent_surfaces_kill_switch_and_fault_injection();
    test_surface_command_dispatcher_and_wire_sizes();
    test_disconnect_kill_switch_and_cold_cache_fault_injection();
    printf("All minifilter contract tests passed.\n");
    return 0;
}
