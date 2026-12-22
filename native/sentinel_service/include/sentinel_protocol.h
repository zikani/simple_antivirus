#ifndef SENTINEL_PROTOCOL_H
#define SENTINEL_PROTOCOL_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SENTINEL_PROTO_MAGIC         0x4C544E53u /* 'SNTL' */
#define SENTINEL_FILTER_CONNECT_MAGIC 0x43544E53u /* 'SNTC' */
#define SENTINEL_PROTO_VERSION       2u
#define SENTINEL_MAX_PAYLOAD_BYTES   4096u
#define SENTINEL_MAX_ID_CHARS        64u
#define SENTINEL_MAX_PATH_CHARS      1024u
#define SENTINEL_MAX_FILE_ID_CHARS   64u
#define SENTINEL_DRV_MAX_PATH_CHARS  512u
#ifndef SENTINEL_MF_VERDICT_MAGIC
#define SENTINEL_MF_VERDICT_MAGIC    0x5644544Eu /* 'NTDV' */
#endif
#ifndef SENTINEL_MF_ACTION_ENUM_DEFINED
#define SENTINEL_MF_ACTION_ENUM_DEFINED
typedef enum SentinelMfVerdictAction {
    SENTINEL_MF_ACTION_ALLOW = 0,
    SENTINEL_MF_ACTION_AUDIT_LOG = 1,
    SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS = 2
} SentinelMfVerdictAction;
#endif
#define SENTINEL_MIN_DEADLINE_MS     10u
#define SENTINEL_MAX_DEADLINE_MS     250u
#define SENTINEL_DEFAULT_DEADLINE_MS 75u

typedef struct SentinelFilterConnectContext {
    uint32_t magic;
    uint32_t protocol_version;
} SentinelFilterConnectContext;

typedef enum SentinelMessageType {
    SENTINEL_MSG_FILE_EVENT = 1,
    SENTINEL_MSG_MOCK_EVENT = 2,
    SENTINEL_MSG_POLICY_QUERY = 3,
    SENTINEL_MSG_POLICY_DECISION = 4,
    SENTINEL_MSG_POLICY_SNAPSHOT_PUSH = 5,
    SENTINEL_MSG_HEALTH_QUERY = 6,
    SENTINEL_MSG_HEALTH_REPORT = 7,
    SENTINEL_MSG_ACK = 8,
    SENTINEL_MSG_ERROR = 9,
    SENTINEL_MSG_EVENT_POLL = 10,
    SENTINEL_MSG_EVENT_EMPTY = 11,
    SENTINEL_MSG_PROCESS_EVENT = 12,
    SENTINEL_MSG_VERDICT_UPDATE = 13,
    SENTINEL_MSG_SURFACE_POLICY_UPDATE = 14,
    SENTINEL_MSG_SURFACE_STATUS_QUERY = 15,
    SENTINEL_MSG_SURFACE_STATUS_REPORT = 16
} SentinelMessageType;

typedef enum SentinelStatusCode {
    SENTINEL_STATUS_OK = 0,
    SENTINEL_STATUS_TIMEOUT_FALLBACK = 1,
    SENTINEL_STATUS_QUEUE_OVERFLOW = 2,
    SENTINEL_STATUS_INVALID_VERSION = 3,
    SENTINEL_STATUS_INVALID_LENGTH = 4,
    SENTINEL_STATUS_INVALID_TYPE = 5,
    SENTINEL_STATUS_MALFORMED_PAYLOAD = 6,
    SENTINEL_STATUS_UNAUTHORIZED_CLIENT = 7,
    SENTINEL_STATUS_POLICY_REJECTED = 8,
    SENTINEL_STATUS_ENGINE_UNAVAILABLE = 9,
    SENTINEL_STATUS_DISCONNECTED = 10
} SentinelStatusCode;

typedef enum SentinelPolicyMode {
    SENTINEL_POLICY_TELEMETRY_ONLY = 1,
    SENTINEL_POLICY_AUDIT_ONLY = 2,
    SENTINEL_POLICY_CONTROLLED_ENFORCE = 3
} SentinelPolicyMode;

typedef enum SentinelTimeoutFallback {
    SENTINEL_FALLBACK_ALLOW_AND_LOG = 1,
    SENTINEL_FALLBACK_AUDIT_AND_QUEUE = 2
} SentinelTimeoutFallback;

typedef enum SentinelDriverOp {
    SENTINEL_DRV_OP_CREATE = 1,
    SENTINEL_DRV_OP_CLEANUP_MODIFIED = 2,
    SENTINEL_DRV_OP_RENAME = 3,
    SENTINEL_DRV_OP_DELETE = 4,
    SENTINEL_DRV_OP_PROCESS_CREATE = 5,
    SENTINEL_DRV_OP_IMAGE_LOAD = 6,
    SENTINEL_DRV_OP_OB_HANDLE_STRIP = 7,
    SENTINEL_DRV_OP_REGISTRY_PROTECT = 8,
    SENTINEL_DRV_OP_WFP_NETWORK = 9,
    SENTINEL_DRV_OP_PROCESS_EXIT = 10,
    SENTINEL_DRV_OP_WRITE = 11
} SentinelDriverOp;

enum SentinelEventFlags {
    SENTINEL_FLAG_EXECUTE_INTENT = 0x01u,
    SENTINEL_FLAG_MODIFIED = 0x02u,
    SENTINEL_FLAG_RENAME = 0x04u,
    SENTINEL_FLAG_REPARSE_POINT = 0x08u,
    SENTINEL_FLAG_ADS = 0x10u,
    SENTINEL_FLAG_IMAGE_LOAD = 0x20u,
    SENTINEL_FLAG_PROCESS_PROTECT = 0x40u,
    SENTINEL_FLAG_NETWORK_CONNECT = 0x80u,
    SENTINEL_FLAG_AMSI_BUFFER = 0x100u
};

typedef struct SentinelFileIdentity {
    uint64_t volume_serial;
    uint64_t size_bytes;
    uint64_t mtime_ns;
    uint32_t is_reparse_point;
    uint32_t is_ads;
    char file_id[SENTINEL_MAX_FILE_ID_CHARS];
    char path[SENTINEL_MAX_PATH_CHARS];
} SentinelFileIdentity;

typedef struct SentinelMessageHeader {
    uint32_t magic;
    uint32_t protocol_version;
    uint32_t message_type;
    uint32_t payload_length;
    uint32_t flags;
    uint32_t status_code;
    uint64_t timestamp_utc_ns;
    char request_id[SENTINEL_MAX_ID_CHARS];
    char correlation_id[SENTINEL_MAX_ID_CHARS];
} SentinelMessageHeader;

typedef struct SentinelIpcMessage {
    SentinelMessageHeader header;
    uint32_t has_file_identity;
    uint32_t reserved;
    SentinelFileIdentity file_identity;
    uint8_t payload[SENTINEL_MAX_PAYLOAD_BYTES];
} SentinelIpcMessage;

typedef struct SentinelPolicySnapshot {
    uint32_t protocol_version;
    uint32_t policy_version;
    uint32_t mode;
    uint32_t decision_deadline_ms;
    uint32_t timeout_fallback;
    uint32_t cache_ttl_seconds;
    uint32_t enforce_known_malicious_only;
} SentinelPolicySnapshot;

typedef struct SentinelKernelVerdictUpdate {
    uint32_t magic;
    uint32_t reserved;
    uint64_t path_hash;
    uint32_t protocol_version;
    uint32_t policy_version;
    uint64_t volume_serial;
    uint64_t file_size_bytes;
    uint64_t mtime_ns;
    uint32_t action;
    uint32_t expires_at_tick_ms;
} SentinelKernelVerdictUpdate;

/* Exact wire layout matching SentinelMfEventRecord in minifilter_protocol.h */
typedef struct SentinelDriverRecordWire {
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
    uint16_t path_utf16[SENTINEL_DRV_MAX_PATH_CHARS];
} SentinelDriverRecordWire;

/* Additive Windows Defender-parity telemetry contracts (AMSI, WFP, ELAM) */
typedef enum SentinelAmsiVerdictCode {
    SENTINEL_AMSI_RESULT_CLEAN = 0,
    SENTINEL_AMSI_RESULT_NOT_DETECTED = 1,
    SENTINEL_AMSI_RESULT_BLOCKED_BY_ADMIN = 16384,
    SENTINEL_AMSI_RESULT_DETECTED = 32768
} SentinelAmsiVerdictCode;

typedef struct SentinelAmsiInspectRequest {
    uint32_t magic;
    uint32_t protocol_version;
    uint32_t session_id;
    uint32_t content_size;
    char app_name[64];
    char content_name[256];
    char sha256_hex[65];
    uint8_t reserved[3];
} SentinelAmsiInspectRequest;

typedef struct SentinelWfpNetworkEvent {
    uint32_t magic;
    uint32_t protocol_version;
    uint32_t process_id;
    uint16_t remote_port;
    uint16_t ip_protocol;
    uint32_t outbound;
    char remote_addr[64];
    char remote_host[256];
} SentinelWfpNetworkEvent;

typedef struct SentinelElamBootTelemetry {
    uint32_t protocol_version;
    uint32_t driver_verified;
    uint32_t elam_policy_active;
    uint32_t ppl_protected;
    uint64_t early_boot_blocked_count;
} SentinelElamBootTelemetry;

/* Additive independent enforcement surface controls & offline kill-switch */
#define SENTINEL_SURFACE_CFG_MAGIC        0x5346434Eu /* 'NCFS' */
#define SENTINEL_SURFACE_NONE             0x00u
#define SENTINEL_SURFACE_REGISTRY         0x01u
#define SENTINEL_SURFACE_FILEOPEN         0x02u
#define SENTINEL_SURFACE_TAMPER_WRITE     0x04u
#define SENTINEL_SURFACE_ALL \
    (SENTINEL_SURFACE_REGISTRY | SENTINEL_SURFACE_FILEOPEN | SENTINEL_SURFACE_TAMPER_WRITE)

typedef enum SentinelSurfaceAction {
    SENTINEL_SURFACE_ACTION_DISABLE = 0,
    SENTINEL_SURFACE_ACTION_ENABLE = 1,
    SENTINEL_SURFACE_ACTION_ROLLBACK = 2,
    SENTINEL_SURFACE_ACTION_KILL_SWITCH = 3
} SentinelSurfaceAction;

typedef struct SentinelSurfacePolicyCommand {
    uint32_t magic;
    uint32_t protocol_version;
    uint32_t policy_version;
    uint32_t surface_mask;
    uint32_t action;
    uint32_t flags;
    uint32_t reserved;
} SentinelSurfacePolicyCommand;

typedef struct SentinelSurfaceStatus {
    uint32_t protocol_version;
    uint32_t enabled_surfaces;
    uint32_t kill_switch_active;
    uint32_t policy_version;
    uint32_t active_mode;
    uint32_t decision_deadline_ms;
    uint64_t kill_switch_activations;
    uint64_t hard_allowlist_bypasses;
    uint64_t fail_open_fallbacks;
} SentinelSurfaceStatus;

SentinelStatusCode sentinel_validate_header(const SentinelMessageHeader* header);
SentinelStatusCode sentinel_validate_message(const SentinelIpcMessage* msg);
SentinelStatusCode sentinel_validate_policy_snapshot(
    const SentinelPolicySnapshot* snapshot,
    uint32_t current_policy_version
);
SentinelStatusCode sentinel_validate_driver_record(
    const SentinelDriverRecordWire* record,
    size_t record_size
);
SentinelStatusCode sentinel_validate_kernel_verdict(
    const SentinelKernelVerdictUpdate* verdict,
    size_t verdict_size
);
SentinelStatusCode sentinel_validate_surface_command(
    const SentinelSurfacePolicyCommand* cmd,
    size_t cmd_size
);
SentinelStatusCode sentinel_validate_amsi_request(const SentinelAmsiInspectRequest* req);
SentinelStatusCode sentinel_validate_wfp_event(const SentinelWfpNetworkEvent* evt);
const char* sentinel_status_name(SentinelStatusCode code);

#ifdef __cplusplus
}
#endif

#endif /* SENTINEL_PROTOCOL_H */
