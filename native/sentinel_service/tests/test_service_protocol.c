#include "sentinel_service.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static SentinelIpcMessage make_valid_file_event(const char* req_id, const char* path) {
    SentinelIpcMessage msg;
    memset(&msg, 0, sizeof(msg));
    msg.header.magic = SENTINEL_PROTO_MAGIC;
    msg.header.protocol_version = SENTINEL_PROTO_VERSION;
    msg.header.message_type = SENTINEL_MSG_FILE_EVENT;
    msg.header.payload_length = 0u;
    msg.header.flags = SENTINEL_FLAG_MODIFIED;
    msg.header.status_code = SENTINEL_STATUS_OK;
    msg.header.timestamp_utc_ns = 1732800000000000000ULL;
    snprintf(msg.header.request_id, sizeof(msg.header.request_id), "%s", req_id);
    snprintf(msg.header.correlation_id, sizeof(msg.header.correlation_id), "corr-%s", req_id);

    msg.has_file_identity = 1u;
    msg.file_identity.volume_serial = 0x12345678u;
    msg.file_identity.size_bytes = 68u;
    msg.file_identity.mtime_ns = 1732800000000000000ULL;
    snprintf(msg.file_identity.file_id, sizeof(msg.file_identity.file_id), "000100000000abcd");
    snprintf(msg.file_identity.path, sizeof(msg.file_identity.path), "%s", path);
    return msg;
}

static void test_protocol_validation_rejects_bad_messages(void) {
    SentinelIpcMessage bad;

    bad = make_valid_file_event("req-1", "C:\\temp\\test.txt");
    assert(sentinel_validate_message(&bad) == SENTINEL_STATUS_OK);

    /* Unknown protocol version */
    bad.header.protocol_version = 99u;
    assert(sentinel_validate_message(&bad) == SENTINEL_STATUS_INVALID_VERSION);

    /* Oversized payload length */
    bad = make_valid_file_event("req-2", "C:\\temp\\test.txt");
    bad.header.payload_length = SENTINEL_MAX_PAYLOAD_BYTES + 1u;
    assert(sentinel_validate_message(&bad) == SENTINEL_STATUS_INVALID_LENGTH);

    /* Invalid message type */
    bad = make_valid_file_event("req-3", "C:\\temp\\test.txt");
    bad.header.message_type = 999u;
    assert(sentinel_validate_message(&bad) == SENTINEL_STATUS_INVALID_TYPE);

    /* Bad magic */
    bad = make_valid_file_event("req-4", "C:\\temp\\test.txt");
    bad.header.magic = 0xDEADBEEFu;
    assert(sentinel_validate_message(&bad) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    /* Unterminated file path */
    bad = make_valid_file_event("req-5", "C:\\temp\\test.txt");
    memset(bad.file_identity.path, 'A', sizeof(bad.file_identity.path));
    assert(sentinel_validate_message(&bad) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    /* Invalid request id characters */
    bad = make_valid_file_event("req$bad", "C:\\temp\\test.txt");
    assert(sentinel_validate_message(&bad) == SENTINEL_STATUS_MALFORMED_PAYLOAD);
}

static void test_service_queue_overflow_auth_and_disconnects(void) {
    SentinelServiceContext ctx;
    SentinelServiceHealth health;
    SentinelIpcMessage msg;
    SentinelIpcMessage popped;
    uint32_t i;

    sentinel_svc_init(&ctx);
    assert(sentinel_svc_start(&ctx) == SENTINEL_STATUS_OK);

    /* Unauthorized client rejected */
    msg = make_valid_file_event("unauth-1", "C:\\temp\\a.txt");
    assert(sentinel_svc_submit_message(&ctx, &msg, 0u) == SENTINEL_STATUS_UNAUTHORIZED_CLIENT);

    /* Fill queue completely */
    for (i = 0u; i < SENTINEL_SVC_MAX_QUEUE; ++i) {
        char req_buf[32];
        snprintf(req_buf, sizeof(req_buf), "req-%u", i);
        msg = make_valid_file_event(req_buf, "C:\\temp\\batch.bin");
        assert(sentinel_svc_submit_message(&ctx, &msg, 1u) == SENTINEL_STATUS_OK);
    }

    /* Next submission triggers deterministic overflow accounting */
    msg = make_valid_file_event("overflow-1", "C:\\temp\\batch.bin");
    assert(sentinel_svc_submit_message(&ctx, &msg, 1u) == SENTINEL_STATUS_QUEUE_OVERFLOW);

    health = sentinel_svc_get_health(&ctx);
    assert(health.queue_depth == SENTINEL_SVC_MAX_QUEUE);
    assert(health.overflow_drops == 1u);
    assert(health.rejected_messages == 1u);

    /* Pop one and emit mock event */
    assert(sentinel_svc_pop_event(&ctx, &popped) == SENTINEL_STATUS_OK);
    assert(sentinel_svc_emit_mock_event(&ctx, "C:\\temp\\eicar.txt", SENTINEL_FLAG_MODIFIED, 68u, 42u) == SENTINEL_STATUS_OK);

    /* Disconnect tracking survives and recovers */
    sentinel_svc_set_driver_connected(&ctx, 1u);
    sentinel_svc_set_driver_connected(&ctx, 0u);
    sentinel_svc_set_engine_connected(&ctx, 1u);
    sentinel_svc_set_engine_connected(&ctx, 0u);
    health = sentinel_svc_get_health(&ctx);
    assert(health.disconnect_count == 2u);

    sentinel_svc_stop(&ctx);
    health = sentinel_svc_get_health(&ctx);
    assert(health.service_running == 0u);
}

static void test_policy_snapshot_monotonic_and_deadline_bounds(void) {
    SentinelServiceContext ctx;
    SentinelPolicySnapshot snap;

    sentinel_svc_init(&ctx);
    sentinel_svc_start(&ctx);

    snap.protocol_version = SENTINEL_PROTO_VERSION;
    snap.policy_version = 2u;
    snap.mode = SENTINEL_POLICY_AUDIT_ONLY;
    snap.decision_deadline_ms = 100u;
    snap.timeout_fallback = SENTINEL_FALLBACK_ALLOW_AND_LOG;
    snap.cache_ttl_seconds = 120u;
    snap.enforce_known_malicious_only = 1u;
    assert(sentinel_svc_apply_policy(&ctx, &snap) == SENTINEL_STATUS_OK);

    /* Anti-rollback check */
    snap.policy_version = 1u;
    assert(sentinel_svc_apply_policy(&ctx, &snap) == SENTINEL_STATUS_POLICY_REJECTED);

    /* Excessive deadline check */
    snap.policy_version = 3u;
    snap.decision_deadline_ms = 5000u;
    assert(sentinel_svc_apply_policy(&ctx, &snap) == SENTINEL_STATUS_POLICY_REJECTED);

    /* Require enforce_known_malicious_only == 1 */
    snap.decision_deadline_ms = 100u;
    snap.enforce_known_malicious_only = 0u;
    assert(sentinel_svc_apply_policy(&ctx, &snap) == SENTINEL_STATUS_POLICY_REJECTED);
}

int main(void) {
    test_protocol_validation_rejects_bad_messages();
    test_service_queue_overflow_auth_and_disconnects();
    test_policy_snapshot_monotonic_and_deadline_bounds();
    printf("All native service & protocol C tests passed.\n");
    return 0;
}
