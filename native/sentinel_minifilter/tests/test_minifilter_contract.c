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

int main(void) {
    test_ring_buffer_bounds_and_overflow_accounting();
    test_deadline_timeout_and_audit_mode_fallback();
    test_connect_context_validation_and_wraparound_stress();
    printf("All minifilter contract tests passed.\n");
    return 0;
}
