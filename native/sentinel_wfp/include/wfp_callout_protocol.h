#ifndef SENTINEL_WFP_CALLOUT_PROTOCOL_H
#define SENTINEL_WFP_CALLOUT_PROTOCOL_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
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

#define SENTINEL_WFP_PROTO_MAGIC       0x50465753u /* 'SWFP' */
#define SENTINEL_WFP_POLICY_CFG_MAGIC  0x43504657u /* 'WFPC' */
#define SENTINEL_WFP_PROTO_VERSION     1u
#define SENTINEL_WFP_MAX_RULES         256u
#define SENTINEL_WFP_MAX_TIMEOUT_MS    250u

typedef enum SentinelWfpMode {
    SENTINEL_WFP_MODE_TELEMETRY_ONLY = 1,
    SENTINEL_WFP_MODE_AUDIT = 2,
    SENTINEL_WFP_MODE_CONTROLLED_BLOCK = 3
} SentinelWfpMode;

typedef enum SentinelWfpAction {
    SENTINEL_WFP_ACTION_PERMIT = 0,
    SENTINEL_WFP_ACTION_AUDIT_ALERT = 1,
    SENTINEL_WFP_ACTION_BLOCK = 2
} SentinelWfpAction;

typedef enum SentinelWfpRuleMatchType {
    SENTINEL_WFP_MATCH_PORT = 1,
    SENTINEL_WFP_MATCH_IPV4 = 2
} SentinelWfpRuleMatchType;

typedef struct SentinelWfpConnectEvent {
    uint32_t magic;
    uint32_t protocol_version;
    uint64_t timestamp_utc_ns;
    uint64_t create_time_100ns;
    uint32_t process_id;
    uint32_t remote_ipv4_be;
    uint16_t remote_port;
    uint8_t protocol;
    uint8_t direction_outbound;
    uint32_t flags;
    uint64_t flow_id;
} SentinelWfpConnectEvent;

typedef struct SentinelWfpIndicatorRule {
    uint32_t match_type;
    uint32_t ipv4_be;
    uint16_t port;
    uint16_t enabled;
    uint32_t rule_id;
} SentinelWfpIndicatorRule;

typedef struct SentinelWfpPolicyConfig {
    uint32_t magic;
    uint32_t protocol_version;
    uint32_t policy_version;
    uint32_t mode;
    uint32_t service_timeout_ms;
    uint32_t reserved;
} SentinelWfpPolicyConfig;

typedef struct SentinelWfpMetrics {
    uint64_t events_inspected;
    uint64_t audit_alerts;
    uint64_t blocked_connections;
    uint64_t timeout_permits;
    uint32_t active_mode;
    uint32_t active_policy_version;
    uint32_t service_connected;
    uint32_t rule_count;
} SentinelWfpMetrics;

typedef struct SentinelWfpRuleTable {
    SentinelWfpIndicatorRule rules[SENTINEL_WFP_MAX_RULES];
    uint32_t count;
} SentinelWfpRuleTable;

void sentinel_wfp_state_init(
    SentinelWfpRuleTable* table,
    SentinelWfpMetrics* metrics
);

int sentinel_wfp_apply_policy(
    SentinelWfpRuleTable* table,
    SentinelWfpMetrics* metrics,
    const SentinelWfpPolicyConfig* cfg
);

int sentinel_wfp_add_rule(
    SentinelWfpRuleTable* table,
    SentinelWfpMetrics* metrics,
    const SentinelWfpIndicatorRule* rule
);

SentinelWfpAction sentinel_wfp_classify_connect(
    const SentinelWfpRuleTable* table,
    SentinelWfpMetrics* metrics,
    const SentinelWfpConnectEvent* evt,
    uint32_t* out_matched_rule_id
);

#ifdef __cplusplus
}
#endif

#endif /* SENTINEL_WFP_CALLOUT_PROTOCOL_H */
