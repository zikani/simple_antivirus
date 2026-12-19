#ifndef SENTINEL_WFP_IOCTL_CLIENT_H
#define SENTINEL_WFP_IOCTL_CLIENT_H

/*
 * Sentinel clean-room WFP control device IOCTL client (GPL-3.0).
 * Reuses native/sentinel_wfp/include/wfp_callout_protocol.h as single source of truth.
 */

#include "wfp_callout_protocol.h"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define SENTINEL_WFP_DOS_DEVICE_PATH "\\\\.\\SentinelWfp"
#define SENTINEL_WFP_DOS_DEVICE_PATH_W L"\\\\.\\SentinelWfp"

typedef enum SentinelWfpClientStatus {
    SENTINEL_WFP_CLIENT_OK = 0,
    SENTINEL_WFP_CLIENT_ERR_INVALID_ARG = -1,
    SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED = -2,
    SENTINEL_WFP_CLIENT_ERR_OPEN_FAILED = -3,
    SENTINEL_WFP_CLIENT_ERR_IOCTL_FAILED = -4,
    SENTINEL_WFP_CLIENT_ERR_SHORT_READ = -5
} SentinelWfpClientStatus;

typedef struct SentinelWfpClient {
#ifdef _WIN32
    HANDLE device_handle;
#else
    int device_fd;
#endif
    uint32_t connected;
    uint32_t last_mode;
    uint32_t last_policy_version;
} SentinelWfpClient;

/* Portable validation & wire-struct builders (tested on Linux & Windows). */
int sentinel_wfp_client_is_valid_mode(uint32_t mode);

int sentinel_wfp_build_policy_cfg(
    SentinelWfpPolicyConfig* out_cfg,
    uint32_t policy_version,
    uint32_t mode,
    uint32_t service_timeout_ms
);

int sentinel_wfp_build_port_rule(
    SentinelWfpIndicatorRule* out_rule,
    uint32_t rule_id,
    uint16_t port,
    uint16_t enabled
);

int sentinel_wfp_build_ipv4_rule(
    SentinelWfpIndicatorRule* out_rule,
    uint32_t rule_id,
    uint32_t ipv4_be,
    uint16_t enabled
);

int sentinel_wfp_build_ipv6_rule(
    SentinelWfpIndicatorRule* out_rule,
    uint32_t rule_id,
    const uint8_t ipv6[16],
    uint16_t enabled
);

/* Lifecycle & DeviceIoControl wrappers (Win32 real IOCTLs; non-Win32 safe stubs). */
void sentinel_wfp_client_init(SentinelWfpClient* client);
int sentinel_wfp_client_open(SentinelWfpClient* client);
void sentinel_wfp_client_close(SentinelWfpClient* client);

int sentinel_wfp_client_set_policy(
    SentinelWfpClient* client,
    const SentinelWfpPolicyConfig* cfg
);

int sentinel_wfp_client_upsert_rule(
    SentinelWfpClient* client,
    const SentinelWfpIndicatorRule* rule
);

int sentinel_wfp_client_remove_rule(
    SentinelWfpClient* client,
    uint32_t rule_id
);

int sentinel_wfp_client_emergency_audit(SentinelWfpClient* client);

int sentinel_wfp_client_get_metrics(
    SentinelWfpClient* client,
    SentinelWfpMetrics* out_metrics
);

#ifdef __cplusplus
}
#endif

#endif /* SENTINEL_WFP_IOCTL_CLIENT_H */
