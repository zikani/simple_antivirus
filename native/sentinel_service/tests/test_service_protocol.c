#include "sentinel_service.h"
#include "wfp_ioctl_client.h"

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

static void fill_utf16_ascii(SentinelDriverRecordWire* rec, const char* ascii_path) {
    size_t i;
    size_t len = strlen(ascii_path);
    TEST_CHECK(len < SENTINEL_DRV_MAX_PATH_CHARS);
    for (i = 0u; i < len; ++i) {
        rec->path_utf16[i] = (uint16_t)(unsigned char)ascii_path[i];
    }
    rec->path_utf16[len] = 0u;
    rec->path_chars = (uint16_t)len;
}

static void test_protocol_validation_rejects_bad_messages(void) {
    SentinelIpcMessage bad;

    bad = make_valid_file_event("req-1", "C:\\temp\\test.txt");
    TEST_CHECK(sentinel_validate_message(&bad) == SENTINEL_STATUS_OK);

    bad.header.protocol_version = 99u;
    TEST_CHECK(sentinel_validate_message(&bad) == SENTINEL_STATUS_INVALID_VERSION);

    bad = make_valid_file_event("req-2", "C:\\temp\\test.txt");
    bad.header.payload_length = SENTINEL_MAX_PAYLOAD_BYTES + 1u;
    TEST_CHECK(sentinel_validate_message(&bad) == SENTINEL_STATUS_INVALID_LENGTH);

    bad = make_valid_file_event("req-3", "C:\\temp\\test.txt");
    bad.header.message_type = 999u;
    TEST_CHECK(sentinel_validate_message(&bad) == SENTINEL_STATUS_INVALID_TYPE);

    bad = make_valid_file_event("req-4", "C:\\temp\\test.txt");
    bad.header.magic = 0xDEADBEEFu;
    TEST_CHECK(sentinel_validate_message(&bad) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    bad = make_valid_file_event("req-5", "C:\\temp\\test.txt");
    memset(bad.file_identity.path, 'A', sizeof(bad.file_identity.path));
    TEST_CHECK(sentinel_validate_message(&bad) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    bad = make_valid_file_event("req$bad", "C:\\temp\\test.txt");
    TEST_CHECK(sentinel_validate_message(&bad) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    bad = make_valid_file_event("req-6", "C:\\temp\\bad\npath.txt");
    TEST_CHECK(sentinel_validate_message(&bad) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    bad = make_valid_file_event("req-7", "C:\\temp\\test.txt");
    bad.header.flags = 0x8000u;
    TEST_CHECK(sentinel_validate_message(&bad) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    bad = make_valid_file_event("req-8", "C:\\temp\\test.txt");
    bad.reserved = 1u;
    TEST_CHECK(sentinel_validate_message(&bad) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    bad = make_valid_file_event("req-9", "C:\\temp\\test.txt");
    bad.has_file_identity = 0u;
    bad.header.message_type = SENTINEL_MSG_HEALTH_QUERY;
    bad.header.payload_length = 8u;
    TEST_CHECK(sentinel_validate_message(&bad) == SENTINEL_STATUS_INVALID_LENGTH);
}

static void test_driver_record_protocol_validation_and_ingestion(void) {
    SentinelServiceContext ctx;
    SentinelDriverRecordWire rec;
    SentinelIpcMessage out_msg;
    SentinelServiceHealth health;

    sentinel_svc_init(&ctx);
    TEST_CHECK(sentinel_svc_start(&ctx) == SENTINEL_STATUS_OK);

    memset(&rec, 0, sizeof(rec));
    rec.magic = SENTINEL_PROTO_MAGIC;
    rec.protocol_version = SENTINEL_PROTO_VERSION;
    rec.operation = SENTINEL_DRV_OP_CLEANUP_MODIFIED;
    rec.timestamp_utc_ns = 1732800000000000000ULL;
    rec.volume_serial = 0xAABBCCDDu;
    rec.file_size_bytes = 68u;
    rec.mtime_ns = 1732800000000000000ULL;
    rec.create_time_100ns = 133700000000000000ULL;
    rec.process_id = 4242u;
    fill_utf16_ascii(&rec, "C:\\Users\\Public\\sample.bin");

    TEST_CHECK(sentinel_svc_ingest_driver_record(&ctx, &rec, sizeof(rec)) == SENTINEL_STATUS_OK);
    TEST_CHECK(sentinel_svc_pop_event(&ctx, &out_msg) == SENTINEL_STATUS_OK);
    TEST_CHECK(out_msg.header.message_type == SENTINEL_MSG_FILE_EVENT);
    TEST_CHECK((out_msg.header.flags & SENTINEL_FLAG_MODIFIED) != 0u);
    TEST_CHECK(strcmp(out_msg.file_identity.path, "C:\\Users\\Public\\sample.bin") == 0);
    TEST_CHECK(out_msg.header.payload_length > 0u);
    TEST_CHECK(strstr((const char*)out_msg.payload, "process_context") != NULL);
    TEST_CHECK(strstr((const char*)out_msg.payload, "create_time_100ns") != NULL);
    TEST_CHECK(strstr((const char*)out_msg.payload, "133700000000000000") != NULL);

    /* Process lifecycle records become identity-bearing engine payloads without file metadata. */
    rec.operation = SENTINEL_DRV_OP_PROCESS_CREATE;
    rec.create_time_100ns = 133700000000000000ULL;
    rec.parent_process_id = 1000u;
    fill_utf16_ascii(&rec, "C:\\Windows\\System32\\notepad.exe");
    TEST_CHECK(sentinel_svc_ingest_driver_record(&ctx, &rec, sizeof(rec)) == SENTINEL_STATUS_OK);
    TEST_CHECK(sentinel_svc_pop_event(&ctx, &out_msg) == SENTINEL_STATUS_OK);
    TEST_CHECK(out_msg.header.message_type == SENTINEL_MSG_PROCESS_EVENT);
    TEST_CHECK(out_msg.has_file_identity == 0u);
    TEST_CHECK(out_msg.header.payload_length > 0u);
    TEST_CHECK(strstr((const char*)out_msg.payload, "process_event") != NULL);
    TEST_CHECK(strstr((const char*)out_msg.payload, "create_time_100ns") != NULL);
    TEST_CHECK(strstr((const char*)out_msg.payload, "133700000000000000") != NULL);
    TEST_CHECK(strstr((const char*)out_msg.payload, "parent_process_id") != NULL);
    TEST_CHECK(strstr((const char*)out_msg.payload, "notepad.exe") != NULL);

    rec.operation = SENTINEL_DRV_OP_IMAGE_LOAD;
    fill_utf16_ascii(&rec, "C:\\Windows\\System32\\sample.dll");
    TEST_CHECK(sentinel_svc_ingest_driver_record(&ctx, &rec, sizeof(rec)) == SENTINEL_STATUS_OK);
    TEST_CHECK(sentinel_svc_pop_event(&ctx, &out_msg) == SENTINEL_STATUS_OK);
    TEST_CHECK(out_msg.header.message_type == SENTINEL_MSG_PROCESS_EVENT);
    TEST_CHECK(strstr((const char*)out_msg.payload, "image_load") != NULL);

    rec.operation = SENTINEL_DRV_OP_PROCESS_EXIT;
    fill_utf16_ascii(&rec, "?");
    TEST_CHECK(sentinel_svc_ingest_driver_record(&ctx, &rec, sizeof(rec)) == SENTINEL_STATUS_OK);
    TEST_CHECK(sentinel_svc_pop_event(&ctx, &out_msg) == SENTINEL_STATUS_OK);
    TEST_CHECK(out_msg.header.message_type == SENTINEL_MSG_PROCESS_EVENT);
    TEST_CHECK(strstr((const char*)out_msg.payload, "exit") != NULL);

    /* Reject wrong size */
    TEST_CHECK(sentinel_svc_ingest_driver_record(&ctx, &rec, 16u) == SENTINEL_STATUS_INVALID_LENGTH);

    /* Reject bad version */
    rec.protocol_version = 7u;
    TEST_CHECK(sentinel_svc_ingest_driver_record(&ctx, &rec, sizeof(rec)) == SENTINEL_STATUS_INVALID_VERSION);

    /* Reject invalid operation */
    rec.protocol_version = SENTINEL_PROTO_VERSION;
    rec.operation = 99u;
    TEST_CHECK(sentinel_svc_ingest_driver_record(&ctx, &rec, sizeof(rec)) == SENTINEL_STATUS_INVALID_TYPE);

    /* Reject zero-length / overflowing path_chars */
    rec.operation = SENTINEL_DRV_OP_CREATE;
    rec.path_chars = 0u;
    TEST_CHECK(sentinel_svc_ingest_driver_record(&ctx, &rec, sizeof(rec)) == SENTINEL_STATUS_INVALID_LENGTH);

    health = sentinel_svc_get_health(&ctx);
    TEST_CHECK(health.rejected_messages == 4u);
}

static void test_rpc_request_dispatch_and_auth(void) {
    SentinelServiceContext ctx;
    SentinelIpcMessage req;
    SentinelIpcMessage reply;
    SentinelPolicySnapshot snap;
    SentinelServiceHealth polled_health;

    sentinel_svc_init(&ctx);
    sentinel_svc_start(&ctx);
    sentinel_svc_emit_mock_event(&ctx, "/tmp/eicar.com", SENTINEL_FLAG_MODIFIED, 68u, 123u);

    /* Unauthorized RPC rejected */
    memset(&req, 0, sizeof(req));
    req.header.magic = SENTINEL_PROTO_MAGIC;
    req.header.protocol_version = SENTINEL_PROTO_VERSION;
    req.header.message_type = SENTINEL_MSG_HEALTH_QUERY;
    req.header.timestamp_utc_ns = 100u;
    snprintf(req.header.request_id, sizeof(req.header.request_id), "rpc-1");
    snprintf(req.header.correlation_id, sizeof(req.header.correlation_id), "rpc-1");
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 0u, &reply) == SENTINEL_STATUS_UNAUTHORIZED_CLIENT);
    TEST_CHECK(reply.header.message_type == SENTINEL_MSG_ERROR);

    /* Authorized HEALTH_QUERY */
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 1u, &reply) == SENTINEL_STATUS_OK);
    TEST_CHECK(reply.header.message_type == SENTINEL_MSG_HEALTH_REPORT);
    TEST_CHECK(reply.header.payload_length == sizeof(SentinelServiceHealth));
    memcpy(&polled_health, reply.payload, sizeof(polled_health));
    TEST_CHECK(polled_health.queue_depth == 1u);

    /* Authorized POLICY_SNAPSHOT_PUSH */
    snap.protocol_version = SENTINEL_PROTO_VERSION;
    snap.policy_version = 2u;
    snap.mode = SENTINEL_POLICY_AUDIT_ONLY;
    snap.decision_deadline_ms = 90u;
    snap.timeout_fallback = SENTINEL_FALLBACK_ALLOW_AND_LOG;
    snap.cache_ttl_seconds = 60u;
    snap.enforce_known_malicious_only = 1u;

    memset(&req, 0, sizeof(req));
    req.header.magic = SENTINEL_PROTO_MAGIC;
    req.header.protocol_version = SENTINEL_PROTO_VERSION;
    req.header.message_type = SENTINEL_MSG_POLICY_SNAPSHOT_PUSH;
    req.header.payload_length = (uint32_t)sizeof(snap);
    req.header.timestamp_utc_ns = 101u;
    snprintf(req.header.request_id, sizeof(req.header.request_id), "rpc-2");
    snprintf(req.header.correlation_id, sizeof(req.header.correlation_id), "rpc-2");
    memcpy(req.payload, &snap, sizeof(snap));
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 1u, &reply) == SENTINEL_STATUS_OK);
    TEST_CHECK(reply.header.message_type == SENTINEL_MSG_ACK);

    /* Authorized EVENT_POLL */
    memset(&req, 0, sizeof(req));
    req.header.magic = SENTINEL_PROTO_MAGIC;
    req.header.protocol_version = SENTINEL_PROTO_VERSION;
    req.header.message_type = SENTINEL_MSG_EVENT_POLL;
    req.header.timestamp_utc_ns = 102u;
    snprintf(req.header.request_id, sizeof(req.header.request_id), "rpc-3");
    snprintf(req.header.correlation_id, sizeof(req.header.correlation_id), "rpc-3");
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 1u, &reply) == SENTINEL_STATUS_OK);
    TEST_CHECK(reply.header.message_type == SENTINEL_MSG_MOCK_EVENT);
    TEST_CHECK(strcmp(reply.file_identity.path, "/tmp/eicar.com") == 0);

    /* Second poll returns EVENT_EMPTY */
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 1u, &reply) == SENTINEL_STATUS_OK);
    TEST_CHECK(reply.header.message_type == SENTINEL_MSG_EVENT_EMPTY);
}

static void test_service_queue_overflow_auth_and_disconnects(void) {
    SentinelServiceContext ctx;
    SentinelServiceHealth health;
    SentinelIpcMessage msg;
    SentinelIpcMessage popped;
    uint32_t i;

    sentinel_svc_init(&ctx);
    TEST_CHECK(sentinel_svc_start(&ctx) == SENTINEL_STATUS_OK);

    msg = make_valid_file_event("unauth-1", "C:\\temp\\a.txt");
    TEST_CHECK(sentinel_svc_submit_message(&ctx, &msg, 0u) == SENTINEL_STATUS_UNAUTHORIZED_CLIENT);

    for (i = 0u; i < SENTINEL_SVC_MAX_QUEUE; ++i) {
        char req_buf[32];
        snprintf(req_buf, sizeof(req_buf), "req-%u", i);
        msg = make_valid_file_event(req_buf, "C:\\temp\\batch.bin");
        TEST_CHECK(sentinel_svc_submit_message(&ctx, &msg, 1u) == SENTINEL_STATUS_OK);
    }

    msg = make_valid_file_event("overflow-1", "C:\\temp\\batch.bin");
    TEST_CHECK(sentinel_svc_submit_message(&ctx, &msg, 1u) == SENTINEL_STATUS_QUEUE_OVERFLOW);

    health = sentinel_svc_get_health(&ctx);
    TEST_CHECK(health.queue_depth == SENTINEL_SVC_MAX_QUEUE);
    TEST_CHECK(health.overflow_drops == 1u);
    TEST_CHECK(health.rejected_messages == 1u);

    TEST_CHECK(sentinel_svc_pop_event(&ctx, &popped) == SENTINEL_STATUS_OK);
    TEST_CHECK(popped.header.message_type == SENTINEL_MSG_FILE_EVENT);
    TEST_CHECK(sentinel_svc_emit_mock_event(&ctx, "C:\\temp\\eicar.txt", SENTINEL_FLAG_MODIFIED, 68u, 42u) == SENTINEL_STATUS_OK);

    sentinel_svc_set_driver_connected(&ctx, 1u);
    sentinel_svc_set_driver_connected(&ctx, 0u);
    sentinel_svc_set_engine_connected(&ctx, 1u);
    sentinel_svc_set_engine_connected(&ctx, 0u);
    health = sentinel_svc_get_health(&ctx);
    TEST_CHECK(health.disconnect_count == 2u);

    sentinel_svc_stop(&ctx);
    health = sentinel_svc_get_health(&ctx);
    TEST_CHECK(health.service_running == 0u);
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
    TEST_CHECK(sentinel_svc_apply_policy(&ctx, &snap) == SENTINEL_STATUS_OK);

    snap.policy_version = 1u;
    TEST_CHECK(sentinel_svc_apply_policy(&ctx, &snap) == SENTINEL_STATUS_POLICY_REJECTED);

    snap.policy_version = 3u;
    snap.decision_deadline_ms = 5000u;
    TEST_CHECK(sentinel_svc_apply_policy(&ctx, &snap) == SENTINEL_STATUS_POLICY_REJECTED);

    snap.decision_deadline_ms = 100u;
    snap.enforce_known_malicious_only = 0u;
    TEST_CHECK(sentinel_svc_apply_policy(&ctx, &snap) == SENTINEL_STATUS_POLICY_REJECTED);
}

static void test_service_crash_recovery_utf16_validation_and_throughput(void) {
    SentinelServiceContext ctx;
    SentinelDriverRecordWire rec;
    SentinelIpcMessage out_msg;
    SentinelServiceHealth health;
    uint32_t i;

    sentinel_svc_init(&ctx);
    TEST_CHECK(sentinel_svc_start(&ctx) == SENTINEL_STATUS_OK);

    /* Unpaired UTF-16 surrogate in path is rejected cleanly without queue insertion */
    memset(&rec, 0, sizeof(rec));
    rec.magic = SENTINEL_PROTO_MAGIC;
    rec.protocol_version = SENTINEL_PROTO_VERSION;
    rec.operation = SENTINEL_DRV_OP_CREATE;
    rec.timestamp_utc_ns = 1732800000000000000ULL;
    rec.path_chars = 2u;
    rec.path_utf16[0] = 0xD800u; /* lone high surrogate */
    rec.path_utf16[1] = 0x0041u;
    TEST_CHECK(sentinel_svc_ingest_driver_record(&ctx, &rec, sizeof(rec)) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    /* Simulate rapid driver/engine disconnect/reconnect churn + queue drain */
    memset(&rec, 0, sizeof(rec));
    rec.magic = SENTINEL_PROTO_MAGIC;
    rec.protocol_version = SENTINEL_PROTO_VERSION;
    rec.operation = SENTINEL_DRV_OP_RENAME;
    rec.timestamp_utc_ns = 1732800000000000000ULL;
    fill_utf16_ascii(&rec, "C:\\Temp\\stress_item.exe");

    for (i = 0u; i < SENTINEL_SVC_MAX_QUEUE * 3u; ++i) {
        if ((i % 32u) == 0u) {
            sentinel_svc_set_driver_connected(&ctx, 1u);
            sentinel_svc_set_driver_connected(&ctx, 0u);
        }
        TEST_CHECK(sentinel_svc_ingest_driver_record(&ctx, &rec, sizeof(rec)) == SENTINEL_STATUS_OK);
        TEST_CHECK(sentinel_svc_pop_event(&ctx, &out_msg) == SENTINEL_STATUS_OK);
        TEST_CHECK((out_msg.header.flags & SENTINEL_FLAG_RENAME) != 0u);
    }

    health = sentinel_svc_get_health(&ctx);
    TEST_CHECK(health.queue_depth == 0u);
    TEST_CHECK(health.overflow_drops == 0u);
    TEST_CHECK(health.events_dispatched == SENTINEL_SVC_MAX_QUEUE * 3u);
}

static void test_defender_parity_ops_amsi_and_wfp_validators(void) {
    SentinelServiceContext ctx;
    SentinelDriverRecordWire rec;
    SentinelIpcMessage out_msg;
    SentinelAmsiInspectRequest amsi;
    SentinelWfpNetworkEvent wfp;

    sentinel_svc_init(&ctx);
    TEST_CHECK(sentinel_svc_start(&ctx) == SENTINEL_STATUS_OK);

    memset(&rec, 0, sizeof(rec));
    rec.magic = SENTINEL_PROTO_MAGIC;
    rec.protocol_version = SENTINEL_PROTO_VERSION;
    rec.operation = SENTINEL_DRV_OP_IMAGE_LOAD;
    rec.timestamp_utc_ns = 1732800000000000000ULL;
    rec.process_id = 777u;
    fill_utf16_ascii(&rec, "C:\\Windows\\System32\\evil.dll");
    TEST_CHECK(sentinel_svc_ingest_driver_record(&ctx, &rec, sizeof(rec)) == SENTINEL_STATUS_OK);
    TEST_CHECK(sentinel_svc_pop_event(&ctx, &out_msg) == SENTINEL_STATUS_OK);
    TEST_CHECK((out_msg.header.flags & SENTINEL_FLAG_IMAGE_LOAD) != 0u);
    TEST_CHECK((out_msg.header.flags & SENTINEL_FLAG_EXECUTE_INTENT) != 0u);

    memset(&amsi, 0, sizeof(amsi));
    amsi.magic = SENTINEL_PROTO_MAGIC;
    amsi.protocol_version = SENTINEL_PROTO_VERSION;
    amsi.session_id = 12u;
    amsi.content_size = 512u;
    snprintf(amsi.app_name, sizeof(amsi.app_name), "PowerShell_7.4");
    snprintf(amsi.content_name, sizeof(amsi.content_name), "script.ps1");
    TEST_CHECK(sentinel_validate_amsi_request(&amsi) == SENTINEL_STATUS_OK);

    amsi.content_size = 0u;
    TEST_CHECK(sentinel_validate_amsi_request(&amsi) == SENTINEL_STATUS_INVALID_LENGTH);

    memset(&wfp, 0, sizeof(wfp));
    wfp.magic = SENTINEL_PROTO_MAGIC;
    wfp.protocol_version = SENTINEL_PROTO_VERSION;
    wfp.process_id = 777u;
    wfp.remote_port = 4444u;
    wfp.ip_protocol = 6u;
    wfp.outbound = 1u;
    snprintf(wfp.remote_addr, sizeof(wfp.remote_addr), "198.51.100.42");
    snprintf(wfp.remote_host, sizeof(wfp.remote_host), "c2.example.invalid");
    TEST_CHECK(sentinel_validate_wfp_event(&wfp) == SENTINEL_STATUS_OK);

    wfp.remote_port = 0u;
    TEST_CHECK(sentinel_validate_wfp_event(&wfp) == SENTINEL_STATUS_MALFORMED_PAYLOAD);
}

static void test_kernel_verdict_queue_roundtrip(void) {
    SentinelServiceContext ctx;
    SentinelKernelVerdictUpdate verdict;
    SentinelKernelVerdictUpdate out[2];
    uint32_t count;

    sentinel_svc_init(&ctx);
    TEST_CHECK(sentinel_svc_start(&ctx) == SENTINEL_STATUS_OK);

    memset(&verdict, 0, sizeof(verdict));
    verdict.magic = SENTINEL_MF_VERDICT_MAGIC;
    verdict.path_hash = 0x1122334455667788ULL;
    verdict.protocol_version = SENTINEL_PROTO_VERSION;
    verdict.policy_version = ctx.active_policy.policy_version;
    verdict.volume_serial = 0u;
    verdict.file_size_bytes = 68u;
    verdict.mtime_ns = 1732800000000000000ULL;
    verdict.action = SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS;
    verdict.expires_at_tick_ms = 0u;

    TEST_CHECK(sentinel_validate_kernel_verdict(&verdict, sizeof(verdict)) == SENTINEL_STATUS_OK);
    TEST_CHECK(sentinel_svc_submit_kernel_verdict(&ctx, &verdict) == SENTINEL_STATUS_OK);
    verdict.magic = 0u;
    TEST_CHECK(sentinel_svc_submit_kernel_verdict(&ctx, &verdict) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    memset(out, 0, sizeof(out));
    count = sentinel_svc_take_kernel_verdicts(&ctx, out, 2u);
    TEST_CHECK(count == 1u);
    TEST_CHECK(out[0].path_hash == 0x1122334455667788ULL);
    TEST_CHECK(out[0].action == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS);
    TEST_CHECK(sentinel_svc_take_kernel_verdicts(&ctx, out, 2u) == 0u);
}

static void test_utf16_malformed_boundaries_and_overflows(void) {
    SentinelDriverRecordWire rec;
    SentinelIpcMessage msg;
    SentinelPolicySnapshot snap;
    SentinelAmsiInspectRequest amsi;
    uint16_t i;

    /* Valid surrogate pair + max boundary path_chars (SENTINEL_DRV_MAX_PATH_CHARS - 1 = 511) */
    memset(&rec, 0, sizeof(rec));
    rec.magic = SENTINEL_PROTO_MAGIC;
    rec.protocol_version = SENTINEL_PROTO_VERSION;
    rec.operation = SENTINEL_DRV_OP_CREATE;
    rec.timestamp_utc_ns = 1732800000000000000ULL;
    rec.path_chars = SENTINEL_DRV_MAX_PATH_CHARS - 1u;
    for (i = 0u; i < rec.path_chars; ++i) {
        rec.path_utf16[i] = (uint16_t)'a';
    }
    rec.path_utf16[rec.path_chars] = 0u;
    TEST_CHECK(sentinel_validate_driver_record(&rec, sizeof(rec)) == SENTINEL_STATUS_OK);

    /* Boundary overflow: path_chars == SENTINEL_DRV_MAX_PATH_CHARS and UINT16_MAX */
    rec.path_chars = SENTINEL_DRV_MAX_PATH_CHARS;
    TEST_CHECK(sentinel_validate_driver_record(&rec, sizeof(rec)) == SENTINEL_STATUS_INVALID_LENGTH);
    rec.path_chars = 0xFFFFu;
    TEST_CHECK(sentinel_validate_driver_record(&rec, sizeof(rec)) == SENTINEL_STATUS_INVALID_LENGTH);

    /* Missing NUL terminator right at path_utf16[path_chars] */
    rec.path_chars = 4u;
    rec.path_utf16[0] = 'C';
    rec.path_utf16[1] = ':';
    rec.path_utf16[2] = '\\';
    rec.path_utf16[3] = 'a';
    rec.path_utf16[4] = 'b';
    TEST_CHECK(sentinel_validate_driver_record(&rec, sizeof(rec)) == SENTINEL_STATUS_MALFORMED_PAYLOAD);
    rec.path_utf16[4] = 0u;

    /* Lone high surrogate, lone low surrogate, reversed surrogate pair, noncharacter 0xFFFF, valid surrogate pair */
    rec.path_chars = 2u;
    rec.path_utf16[2] = 0u;
    rec.path_utf16[0] = 0xD800u;
    rec.path_utf16[1] = 0x0041u;
    TEST_CHECK(sentinel_validate_driver_record(&rec, sizeof(rec)) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    rec.path_utf16[0] = 0xDC00u;
    rec.path_utf16[1] = 0x0041u;
    TEST_CHECK(sentinel_validate_driver_record(&rec, sizeof(rec)) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    rec.path_utf16[0] = 0xDC00u;
    rec.path_utf16[1] = 0xD800u;
    TEST_CHECK(sentinel_validate_driver_record(&rec, sizeof(rec)) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    rec.path_utf16[0] = 0xFFFFu;
    rec.path_utf16[1] = 0x0041u;
    TEST_CHECK(sentinel_validate_driver_record(&rec, sizeof(rec)) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    rec.path_utf16[0] = 0xD83Du;
    rec.path_utf16[1] = 0xDE00u;
    TEST_CHECK(sentinel_validate_driver_record(&rec, sizeof(rec)) == SENTINEL_STATUS_OK);

    /* Trailing unpaired high surrogate at end of string */
    rec.path_chars = 1u;
    rec.path_utf16[0] = 0xDBFFu;
    rec.path_utf16[1] = 0u;
    TEST_CHECK(sentinel_validate_driver_record(&rec, sizeof(rec)) == SENTINEL_STATUS_MALFORMED_PAYLOAD);

    /* Size overflow / underflow on record_size */
    rec.path_chars = 1u;
    rec.path_utf16[0] = 'x';
    TEST_CHECK(sentinel_validate_driver_record(&rec, SIZE_MAX) == SENTINEL_STATUS_INVALID_LENGTH);
    TEST_CHECK(sentinel_validate_driver_record(&rec, sizeof(rec) + 1u) == SENTINEL_STATUS_INVALID_LENGTH);

    /* Message header UINT32_MAX payload_length & valid max SENTINEL_MAX_PAYLOAD_BYTES */
    msg = make_valid_file_event("bnd-1", "C:\\temp\\a.bin");
    msg.header.payload_length = SENTINEL_MAX_PAYLOAD_BYTES;
    TEST_CHECK(sentinel_validate_message(&msg) == SENTINEL_STATUS_OK);
    msg.header.payload_length = 0xFFFFFFFFu;
    TEST_CHECK(sentinel_validate_message(&msg) == SENTINEL_STATUS_INVALID_LENGTH);

    /* Policy deadline/TTL boundaries & overflow */
    snap.protocol_version = SENTINEL_PROTO_VERSION;
    snap.policy_version = 10u;
    snap.mode = SENTINEL_POLICY_CONTROLLED_ENFORCE;
    snap.decision_deadline_ms = SENTINEL_MIN_DEADLINE_MS;
    snap.timeout_fallback = SENTINEL_FALLBACK_AUDIT_AND_QUEUE;
    snap.cache_ttl_seconds = 5u;
    snap.enforce_known_malicious_only = 1u;
    TEST_CHECK(sentinel_validate_policy_snapshot(&snap, 10u) == SENTINEL_STATUS_OK);

    snap.decision_deadline_ms = 0xFFFFFFFFu;
    TEST_CHECK(sentinel_validate_policy_snapshot(&snap, 10u) == SENTINEL_STATUS_POLICY_REJECTED);
    snap.decision_deadline_ms = SENTINEL_MAX_DEADLINE_MS;
    snap.cache_ttl_seconds = 3601u;
    TEST_CHECK(sentinel_validate_policy_snapshot(&snap, 10u) == SENTINEL_STATUS_POLICY_REJECTED);

    /* AMSI content_size UINT32_MAX overflow & valid 64MiB boundary */
    memset(&amsi, 0, sizeof(amsi));
    amsi.magic = SENTINEL_PROTO_MAGIC;
    amsi.protocol_version = SENTINEL_PROTO_VERSION;
    snprintf(amsi.app_name, sizeof(amsi.app_name), "pwsh.exe");
    amsi.content_size = 64u * 1024u * 1024u;
    TEST_CHECK(sentinel_validate_amsi_request(&amsi) == SENTINEL_STATUS_OK);
    amsi.content_size = (64u * 1024u * 1024u) + 1u;
    TEST_CHECK(sentinel_validate_amsi_request(&amsi) == SENTINEL_STATUS_INVALID_LENGTH);
    amsi.content_size = 0xFFFFFFFFu;
    TEST_CHECK(sentinel_validate_amsi_request(&amsi) == SENTINEL_STATUS_INVALID_LENGTH);
}

static void test_wfp_ioctl_client_builders_and_guards(void) {
    SentinelWfpClient client;
    SentinelWfpPolicyConfig cfg;
    SentinelWfpIndicatorRule rule;
    uint8_t ipv6[16];
    uint8_t zero_ipv6[16];

    sentinel_wfp_client_init(&client);
    TEST_CHECK(client.connected == 0u);
    TEST_CHECK(client.last_mode == (uint32_t)SENTINEL_WFP_MODE_AUDIT);

    TEST_CHECK(sentinel_wfp_client_is_valid_mode((uint32_t)SENTINEL_WFP_MODE_TELEMETRY_ONLY) == 1);
    TEST_CHECK(sentinel_wfp_client_is_valid_mode((uint32_t)SENTINEL_WFP_MODE_AUDIT) == 1);
    TEST_CHECK(sentinel_wfp_client_is_valid_mode((uint32_t)SENTINEL_WFP_MODE_CONTROLLED_BLOCK) == 1);
    TEST_CHECK(sentinel_wfp_client_is_valid_mode(0u) == 0);
    TEST_CHECK(sentinel_wfp_client_is_valid_mode(99u) == 0);

    TEST_CHECK(sentinel_wfp_build_policy_cfg(&cfg, 1u, (uint32_t)SENTINEL_WFP_MODE_AUDIT, 150u) == SENTINEL_WFP_CLIENT_OK);
    TEST_CHECK(cfg.magic == SENTINEL_WFP_POLICY_CFG_MAGIC);
    TEST_CHECK(cfg.protocol_version == SENTINEL_WFP_PROTO_VERSION);
    TEST_CHECK(cfg.policy_version == 1u);
    TEST_CHECK(cfg.mode == (uint32_t)SENTINEL_WFP_MODE_AUDIT);
    TEST_CHECK(cfg.service_timeout_ms == 150u);
    TEST_CHECK(sentinel_wfp_build_policy_cfg(&cfg, 0u, (uint32_t)SENTINEL_WFP_MODE_AUDIT, 150u) == SENTINEL_WFP_CLIENT_ERR_INVALID_ARG);
    TEST_CHECK(sentinel_wfp_build_policy_cfg(&cfg, 1u, 99u, 150u) == SENTINEL_WFP_CLIENT_ERR_INVALID_ARG);
    TEST_CHECK(sentinel_wfp_build_policy_cfg(&cfg, 1u, (uint32_t)SENTINEL_WFP_MODE_AUDIT, 0u) == SENTINEL_WFP_CLIENT_ERR_INVALID_ARG);
    TEST_CHECK(sentinel_wfp_build_policy_cfg(&cfg, 1u, (uint32_t)SENTINEL_WFP_MODE_AUDIT, SENTINEL_WFP_MAX_TIMEOUT_MS + 1u) == SENTINEL_WFP_CLIENT_ERR_INVALID_ARG);

    TEST_CHECK(sentinel_wfp_build_port_rule(&rule, 10u, 4444u, 1u) == SENTINEL_WFP_CLIENT_OK);
    TEST_CHECK(rule.match_type == (uint32_t)SENTINEL_WFP_MATCH_PORT);
    TEST_CHECK(rule.port == 4444u);
    TEST_CHECK(rule.enabled == 1u);
    TEST_CHECK(sentinel_wfp_build_port_rule(&rule, 0u, 4444u, 1u) == SENTINEL_WFP_CLIENT_ERR_INVALID_ARG);
    TEST_CHECK(sentinel_wfp_build_port_rule(&rule, 10u, 0u, 1u) == SENTINEL_WFP_CLIENT_ERR_INVALID_ARG);

    TEST_CHECK(sentinel_wfp_build_ipv4_rule(&rule, 11u, 0x01020304u, 1u) == SENTINEL_WFP_CLIENT_OK);
    TEST_CHECK(rule.match_type == (uint32_t)SENTINEL_WFP_MATCH_IPV4);
    TEST_CHECK(rule.ipv4_be == 0x01020304u);
    TEST_CHECK(sentinel_wfp_build_ipv4_rule(&rule, 11u, 0u, 1u) == SENTINEL_WFP_CLIENT_ERR_INVALID_ARG);

    memset(zero_ipv6, 0, sizeof(zero_ipv6));
    memset(ipv6, 0, sizeof(ipv6));
    ipv6[0] = 0x20u;
    ipv6[1] = 0x01u;
    ipv6[2] = 0x0du;
    ipv6[3] = 0xb8u;
    ipv6[15] = 0x01u;
    TEST_CHECK(sentinel_wfp_build_ipv6_rule(&rule, 12u, ipv6, 1u) == SENTINEL_WFP_CLIENT_OK);
    TEST_CHECK(rule.match_type == (uint32_t)SENTINEL_WFP_MATCH_IPV6);
    TEST_CHECK(memcmp(rule.ipv6, ipv6, 16u) == 0);
    TEST_CHECK(sentinel_wfp_build_ipv6_rule(&rule, 12u, zero_ipv6, 1u) == SENTINEL_WFP_CLIENT_ERR_INVALID_ARG);
    TEST_CHECK(sentinel_wfp_build_ipv6_rule(&rule, 12u, NULL, 1u) == SENTINEL_WFP_CLIENT_ERR_INVALID_ARG);

#ifndef _WIN32
    SentinelWfpMetrics metrics;
    TEST_CHECK(sentinel_wfp_client_open(&client) == SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED);
    TEST_CHECK(sentinel_wfp_client_set_policy(&client, &cfg) == SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED);
    TEST_CHECK(sentinel_wfp_client_upsert_rule(&client, &rule) == SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED);
    TEST_CHECK(sentinel_wfp_client_remove_rule(&client, 12u) == SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED);
    TEST_CHECK(sentinel_wfp_client_remove_rule(&client, 0u) == SENTINEL_WFP_CLIENT_ERR_INVALID_ARG);
    TEST_CHECK(sentinel_wfp_client_emergency_audit(&client) == SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED);
    TEST_CHECK(sentinel_wfp_client_get_metrics(&client, &metrics) == SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED);
#endif
    sentinel_wfp_client_close(&client);
}

static void test_surface_policy_ipc_and_kill_switch(void) {
    SentinelServiceContext ctx;
    SentinelIpcMessage req;
    SentinelIpcMessage reply;
    SentinelSurfacePolicyCommand cmd;
    SentinelSurfacePolicyCommand drained[4];
    SentinelSurfaceStatus st;

    sentinel_svc_init(&ctx);
    TEST_CHECK(sentinel_svc_start(&ctx) == SENTINEL_STATUS_OK);
    TEST_CHECK(sizeof(SentinelSurfacePolicyCommand) == 28u);
    TEST_CHECK(sizeof(SentinelSurfaceStatus) == 48u);

    /* Query default surface status (telemetry-only, zero surfaces enabled) */
    memset(&req, 0, sizeof(req));
    req.header.magic = SENTINEL_PROTO_MAGIC;
    req.header.protocol_version = SENTINEL_PROTO_VERSION;
    req.header.message_type = SENTINEL_MSG_SURFACE_STATUS_QUERY;
    req.header.timestamp_utc_ns = 100u;
    snprintf(req.header.request_id, sizeof(req.header.request_id), "surf-q1");
    snprintf(req.header.correlation_id, sizeof(req.header.correlation_id), "surf-c1");
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 1u, &reply) == SENTINEL_STATUS_OK);
    TEST_CHECK(reply.header.message_type == SENTINEL_MSG_SURFACE_STATUS_REPORT);
    TEST_CHECK(reply.header.payload_length == sizeof(SentinelSurfaceStatus));
    memcpy(&st, reply.payload, sizeof(st));
    TEST_CHECK(st.enabled_surfaces == SENTINEL_SURFACE_NONE);
    TEST_CHECK(st.kill_switch_active == 0u);
    TEST_CHECK(st.active_mode == SENTINEL_POLICY_TELEMETRY_ONLY);

    /* Unauthorized client is rejected */
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 0u, &reply) == SENTINEL_STATUS_UNAUTHORIZED_CLIENT);

    /* Enable REGISTRY and FILEOPEN */
    memset(&cmd, 0, sizeof(cmd));
    cmd.magic = SENTINEL_SURFACE_CFG_MAGIC;
    cmd.protocol_version = SENTINEL_PROTO_VERSION;
    cmd.policy_version = 2u;
    cmd.surface_mask = SENTINEL_SURFACE_REGISTRY | SENTINEL_SURFACE_FILEOPEN;
    cmd.action = SENTINEL_SURFACE_ACTION_ENABLE;
    memset(&req, 0, sizeof(req));
    req.header.magic = SENTINEL_PROTO_MAGIC;
    req.header.protocol_version = SENTINEL_PROTO_VERSION;
    req.header.message_type = SENTINEL_MSG_SURFACE_POLICY_UPDATE;
    req.header.payload_length = sizeof(cmd);
    req.header.timestamp_utc_ns = 101u;
    snprintf(req.header.request_id, sizeof(req.header.request_id), "surf-u1");
    snprintf(req.header.correlation_id, sizeof(req.header.correlation_id), "surf-c2");
    memcpy(req.payload, &cmd, sizeof(cmd));
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 1u, &reply) == SENTINEL_STATUS_OK);
    memcpy(&st, reply.payload, sizeof(st));
    TEST_CHECK(st.enabled_surfaces == (SENTINEL_SURFACE_REGISTRY | SENTINEL_SURFACE_FILEOPEN));

    /* Reject rollback policy version */
    cmd.policy_version = 1u;
    memcpy(req.payload, &cmd, sizeof(cmd));
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 1u, &reply) == SENTINEL_STATUS_POLICY_REJECTED);

    /* Rollback FILEOPEN independently */
    cmd.action = SENTINEL_SURFACE_ACTION_ROLLBACK;
    cmd.surface_mask = SENTINEL_SURFACE_FILEOPEN;
    cmd.policy_version = 0u;
    memcpy(req.payload, &cmd, sizeof(cmd));
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 1u, &reply) == SENTINEL_STATUS_OK);
    memcpy(&st, reply.payload, sizeof(st));
    TEST_CHECK(st.enabled_surfaces == SENTINEL_SURFACE_REGISTRY);

    /* Engage offline kill-switch */
    cmd.action = SENTINEL_SURFACE_ACTION_KILL_SWITCH;
    cmd.surface_mask = 0u;
    memcpy(req.payload, &cmd, sizeof(cmd));
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 1u, &reply) == SENTINEL_STATUS_OK);
    memcpy(&st, reply.payload, sizeof(st));
    TEST_CHECK(st.kill_switch_active == 1u);
    TEST_CHECK(st.enabled_surfaces == SENTINEL_SURFACE_NONE);
    TEST_CHECK(st.active_mode == SENTINEL_POLICY_TELEMETRY_ONLY);

    /* Re-enable rejected once kill-switch is active */
    cmd.action = SENTINEL_SURFACE_ACTION_ENABLE;
    cmd.surface_mask = SENTINEL_SURFACE_REGISTRY;
    cmd.policy_version = 99u;
    memcpy(req.payload, &cmd, sizeof(cmd));
    TEST_CHECK(sentinel_svc_handle_rpc_request(&ctx, &req, 1u, &reply) == SENTINEL_STATUS_POLICY_REJECTED);

    /* Verify FIFO drain of queued driver commands (enable, rollback, kill-switch) */
    TEST_CHECK(sentinel_svc_take_surface_commands(&ctx, drained, 4u) == 3u);
    TEST_CHECK(drained[0].action == SENTINEL_SURFACE_ACTION_ENABLE);
    TEST_CHECK(drained[1].action == SENTINEL_SURFACE_ACTION_ROLLBACK);
    TEST_CHECK(drained[2].action == SENTINEL_SURFACE_ACTION_KILL_SWITCH);
    TEST_CHECK(sentinel_svc_take_surface_commands(&ctx, drained, 4u) == 0u);

    sentinel_svc_stop(&ctx);
}

int main(void) {
    test_kernel_verdict_queue_roundtrip();
    test_protocol_validation_rejects_bad_messages();
    test_driver_record_protocol_validation_and_ingestion();
    test_rpc_request_dispatch_and_auth();
    test_service_queue_overflow_auth_and_disconnects();
    test_policy_snapshot_monotonic_and_deadline_bounds();
    test_service_crash_recovery_utf16_validation_and_throughput();
    test_defender_parity_ops_amsi_and_wfp_validators();
    test_utf16_malformed_boundaries_and_overflows();
    test_wfp_ioctl_client_builders_and_guards();
    test_surface_policy_ipc_and_kill_switch();
    printf("All native service & protocol C tests passed.\n");
    return 0;
}
