#ifndef SENTINEL_SERVICE_H
#define SENTINEL_SERVICE_H

#include "sentinel_protocol.h"

#ifdef __cplusplus
extern "C" {
#endif

#define SENTINEL_SVC_MAX_QUEUE    256u
#define SENTINEL_MAX_PIPE_INSTANCES 8u
#define SENTINEL_IPC_PIPE_NAME    "\\\\.\\pipe\\SentinelCoreIPC"
#define SENTINEL_FILTER_PORT_NAME L"\\SentinelFilterPort"

typedef struct SentinelServiceHealth {
    uint32_t service_running;
    uint32_t driver_connected;
    uint32_t engine_connected;
    uint32_t queue_depth;
    uint32_t queue_capacity;
    uint32_t active_policy_version;
    uint32_t policy_mode;
    uint64_t events_received;
    uint64_t events_dispatched;
    uint64_t overflow_drops;
    uint64_t rejected_messages;
    uint64_t disconnect_count;
    uint64_t timeout_fallbacks;
} SentinelServiceHealth;

typedef struct SentinelServiceContext {
    SentinelServiceHealth health;
    SentinelPolicySnapshot active_policy;
    /* Keep the large ring buffer off the Windows 1 MiB default thread stack. */
    SentinelIpcMessage* queue;
    uint32_t head;
    uint32_t tail;
    uint32_t count;
    uint64_t next_mock_seq;
    uint64_t next_driver_seq;
    uint32_t pending_verdicts;
    uint32_t verdict_drops;
    SentinelKernelVerdictUpdate verdicts[64];
    SentinelSurfaceStatus surface_status;
    uint32_t pending_surface_cmds;
    SentinelSurfacePolicyCommand surface_cmds[16];
} SentinelServiceContext;

void sentinel_svc_init(SentinelServiceContext* ctx);
SentinelStatusCode sentinel_svc_start(SentinelServiceContext* ctx);
void sentinel_svc_stop(SentinelServiceContext* ctx);
void sentinel_svc_set_driver_connected(SentinelServiceContext* ctx, uint32_t connected);
void sentinel_svc_set_engine_connected(SentinelServiceContext* ctx, uint32_t connected);
void sentinel_svc_record_disconnect(SentinelServiceContext* ctx);

SentinelStatusCode sentinel_svc_submit_message(
    SentinelServiceContext* ctx,
    const SentinelIpcMessage* msg,
    uint32_t client_authorized
);

SentinelStatusCode sentinel_svc_ingest_driver_record(
    SentinelServiceContext* ctx,
    const void* raw_record,
    size_t record_size
);

SentinelStatusCode sentinel_svc_pop_event(
    SentinelServiceContext* ctx,
    SentinelIpcMessage* out_msg
);

SentinelStatusCode sentinel_svc_emit_mock_event(
    SentinelServiceContext* ctx,
    const char* path,
    uint32_t flags,
    uint64_t size_bytes,
    uint64_t timestamp_utc_ns
);

SentinelStatusCode sentinel_svc_apply_policy(
    SentinelServiceContext* ctx,
    const SentinelPolicySnapshot* snapshot
);

SentinelStatusCode sentinel_svc_submit_kernel_verdict(
    SentinelServiceContext* ctx,
    const SentinelKernelVerdictUpdate* verdict
);

uint32_t sentinel_svc_take_kernel_verdicts(
    SentinelServiceContext* ctx,
    SentinelKernelVerdictUpdate* out_verdicts,
    uint32_t max_count
);

SentinelStatusCode sentinel_svc_handle_rpc_request(
    SentinelServiceContext* ctx,
    const SentinelIpcMessage* req,
    uint32_t client_authorized,
    SentinelIpcMessage* out_reply
);

SentinelStatusCode sentinel_svc_apply_surface_command(
    SentinelServiceContext* ctx,
    const SentinelSurfacePolicyCommand* cmd
);

uint32_t sentinel_svc_take_surface_commands(
    SentinelServiceContext* ctx,
    SentinelSurfacePolicyCommand* out_cmds,
    uint32_t max_count
);

SentinelSurfaceStatus sentinel_svc_get_surface_status(const SentinelServiceContext* ctx);

SentinelServiceHealth sentinel_svc_get_health(const SentinelServiceContext* ctx);

#ifdef __cplusplus
}
#endif

#endif /* SENTINEL_SERVICE_H */
