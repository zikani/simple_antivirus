#include "wfp_ioctl_client.h"

#include <string.h>

int sentinel_wfp_client_is_valid_mode(uint32_t mode) {
    return (mode == (uint32_t)SENTINEL_WFP_MODE_TELEMETRY_ONLY ||
            mode == (uint32_t)SENTINEL_WFP_MODE_AUDIT ||
            mode == (uint32_t)SENTINEL_WFP_MODE_CONTROLLED_BLOCK)
               ? 1
               : 0;
}

int sentinel_wfp_build_policy_cfg(
    SentinelWfpPolicyConfig* out_cfg,
    uint32_t policy_version,
    uint32_t mode,
    uint32_t service_timeout_ms
) {
    if (out_cfg == NULL || policy_version == 0u) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    if (!sentinel_wfp_client_is_valid_mode(mode)) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    if (service_timeout_ms == 0u || service_timeout_ms > SENTINEL_WFP_MAX_TIMEOUT_MS) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    memset(out_cfg, 0, sizeof(*out_cfg));
    out_cfg->magic = SENTINEL_WFP_POLICY_CFG_MAGIC;
    out_cfg->protocol_version = SENTINEL_WFP_PROTO_VERSION;
    out_cfg->policy_version = policy_version;
    out_cfg->mode = mode;
    out_cfg->service_timeout_ms = service_timeout_ms;
    out_cfg->reserved = 0u;
    return SENTINEL_WFP_CLIENT_OK;
}

int sentinel_wfp_build_port_rule(
    SentinelWfpIndicatorRule* out_rule,
    uint32_t rule_id,
    uint16_t port,
    uint16_t enabled
) {
    if (out_rule == NULL || rule_id == 0u || port == 0u) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    memset(out_rule, 0, sizeof(*out_rule));
    out_rule->match_type = (uint32_t)SENTINEL_WFP_MATCH_PORT;
    out_rule->port = port;
    out_rule->enabled = enabled ? 1u : 0u;
    out_rule->rule_id = rule_id;
    return SENTINEL_WFP_CLIENT_OK;
}

int sentinel_wfp_build_ipv4_rule(
    SentinelWfpIndicatorRule* out_rule,
    uint32_t rule_id,
    uint32_t ipv4_be,
    uint16_t enabled
) {
    if (out_rule == NULL || rule_id == 0u || ipv4_be == 0u) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    memset(out_rule, 0, sizeof(*out_rule));
    out_rule->match_type = (uint32_t)SENTINEL_WFP_MATCH_IPV4;
    out_rule->ipv4_be = ipv4_be;
    out_rule->enabled = enabled ? 1u : 0u;
    out_rule->rule_id = rule_id;
    return SENTINEL_WFP_CLIENT_OK;
}

int sentinel_wfp_build_ipv6_rule(
    SentinelWfpIndicatorRule* out_rule,
    uint32_t rule_id,
    const uint8_t ipv6[16],
    uint16_t enabled
) {
    int non_zero = 0;
    size_t i;
    if (out_rule == NULL || rule_id == 0u || ipv6 == NULL) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    for (i = 0u; i < 16u; ++i) {
        if (ipv6[i] != 0u) {
            non_zero = 1;
            break;
        }
    }
    if (!non_zero) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    memset(out_rule, 0, sizeof(*out_rule));
    out_rule->match_type = (uint32_t)SENTINEL_WFP_MATCH_IPV6;
    memcpy(out_rule->ipv6, ipv6, 16u);
    out_rule->enabled = enabled ? 1u : 0u;
    out_rule->rule_id = rule_id;
    return SENTINEL_WFP_CLIENT_OK;
}

static int validate_rule_before_send(const SentinelWfpIndicatorRule* rule) {
    if (rule == NULL || rule->rule_id == 0u) {
        return 0;
    }
    if (rule->match_type == (uint32_t)SENTINEL_WFP_MATCH_PORT) {
        return rule->port != 0u ? 1 : 0;
    }
    if (rule->match_type == (uint32_t)SENTINEL_WFP_MATCH_IPV4) {
        return rule->ipv4_be != 0u ? 1 : 0;
    }
    if (rule->match_type == (uint32_t)SENTINEL_WFP_MATCH_IPV6) {
        size_t i;
        for (i = 0u; i < 16u; ++i) {
            if (rule->ipv6[i] != 0u) {
                return 1;
            }
        }
        return 0;
    }
    return 0;
}

void sentinel_wfp_client_init(SentinelWfpClient* client) {
    if (client == NULL) {
        return;
    }
    memset(client, 0, sizeof(*client));
#ifdef _WIN32
    client->device_handle = INVALID_HANDLE_VALUE;
#else
    client->device_fd = -1;
#endif
    client->connected = 0u;
    client->last_mode = (uint32_t)SENTINEL_WFP_MODE_AUDIT;
    client->last_policy_version = 0u;
}

#ifdef _WIN32

int sentinel_wfp_client_open(SentinelWfpClient* client) {
    HANDLE h;
    if (client == NULL) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    if (client->connected && client->device_handle != INVALID_HANDLE_VALUE) {
        return SENTINEL_WFP_CLIENT_OK;
    }
    h = CreateFileW(
        SENTINEL_WFP_DOS_DEVICE_PATH_W,
        GENERIC_READ | GENERIC_WRITE,
        0,
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );
    if (h == INVALID_HANDLE_VALUE) {
        client->connected = 0u;
        return SENTINEL_WFP_CLIENT_ERR_OPEN_FAILED;
    }
    client->device_handle = h;
    client->connected = 1u;
    return SENTINEL_WFP_CLIENT_OK;
}

void sentinel_wfp_client_close(SentinelWfpClient* client) {
    if (client == NULL) {
        return;
    }
    if (client->device_handle != INVALID_HANDLE_VALUE && client->device_handle != NULL) {
        CloseHandle(client->device_handle);
    }
    client->device_handle = INVALID_HANDLE_VALUE;
    client->connected = 0u;
}

int sentinel_wfp_client_set_policy(
    SentinelWfpClient* client,
    const SentinelWfpPolicyConfig* cfg
) {
    DWORD bytes_returned = 0;
    BOOL ok;
    if (client == NULL || cfg == NULL) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    if (cfg->magic != SENTINEL_WFP_POLICY_CFG_MAGIC ||
        cfg->protocol_version != SENTINEL_WFP_PROTO_VERSION ||
        cfg->policy_version == 0u ||
        !sentinel_wfp_client_is_valid_mode(cfg->mode) ||
        cfg->service_timeout_ms == 0u ||
        cfg->service_timeout_ms > SENTINEL_WFP_MAX_TIMEOUT_MS) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    if (!client->connected || client->device_handle == INVALID_HANDLE_VALUE) {
        return SENTINEL_WFP_CLIENT_ERR_OPEN_FAILED;
    }
    ok = DeviceIoControl(
        client->device_handle,
        IOCTL_SENTINEL_WFP_SET_POLICY,
        (LPVOID)cfg,
        (DWORD)sizeof(*cfg),
        NULL,
        0,
        &bytes_returned,
        NULL
    );
    if (!ok) {
        return SENTINEL_WFP_CLIENT_ERR_IOCTL_FAILED;
    }
    client->last_mode = cfg->mode;
    client->last_policy_version = cfg->policy_version;
    return SENTINEL_WFP_CLIENT_OK;
}

int sentinel_wfp_client_upsert_rule(
    SentinelWfpClient* client,
    const SentinelWfpIndicatorRule* rule
) {
    DWORD bytes_returned = 0;
    BOOL ok;
    if (client == NULL || !validate_rule_before_send(rule)) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    if (!client->connected || client->device_handle == INVALID_HANDLE_VALUE) {
        return SENTINEL_WFP_CLIENT_ERR_OPEN_FAILED;
    }
    ok = DeviceIoControl(
        client->device_handle,
        IOCTL_SENTINEL_WFP_UPSERT_RULE,
        (LPVOID)rule,
        (DWORD)sizeof(*rule),
        NULL,
        0,
        &bytes_returned,
        NULL
    );
    return ok ? SENTINEL_WFP_CLIENT_OK : SENTINEL_WFP_CLIENT_ERR_IOCTL_FAILED;
}

int sentinel_wfp_client_remove_rule(
    SentinelWfpClient* client,
    uint32_t rule_id
) {
    DWORD bytes_returned = 0;
    BOOL ok;
    if (client == NULL || rule_id == 0u) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    if (!client->connected || client->device_handle == INVALID_HANDLE_VALUE) {
        return SENTINEL_WFP_CLIENT_ERR_OPEN_FAILED;
    }
    ok = DeviceIoControl(
        client->device_handle,
        IOCTL_SENTINEL_WFP_REMOVE_RULE,
        &rule_id,
        (DWORD)sizeof(rule_id),
        NULL,
        0,
        &bytes_returned,
        NULL
    );
    return ok ? SENTINEL_WFP_CLIENT_OK : SENTINEL_WFP_CLIENT_ERR_IOCTL_FAILED;
}

int sentinel_wfp_client_emergency_audit(SentinelWfpClient* client) {
    DWORD bytes_returned = 0;
    BOOL ok;
    if (client == NULL) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    if (!client->connected || client->device_handle == INVALID_HANDLE_VALUE) {
        return SENTINEL_WFP_CLIENT_ERR_OPEN_FAILED;
    }
    ok = DeviceIoControl(
        client->device_handle,
        IOCTL_SENTINEL_WFP_EMERGENCY_AUDIT,
        NULL,
        0,
        NULL,
        0,
        &bytes_returned,
        NULL
    );
    if (!ok) {
        return SENTINEL_WFP_CLIENT_ERR_IOCTL_FAILED;
    }
    client->last_mode = (uint32_t)SENTINEL_WFP_MODE_AUDIT;
    return SENTINEL_WFP_CLIENT_OK;
}

int sentinel_wfp_client_get_metrics(
    SentinelWfpClient* client,
    SentinelWfpMetrics* out_metrics
) {
    DWORD bytes_returned = 0;
    BOOL ok;
    if (client == NULL || out_metrics == NULL) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    if (!client->connected || client->device_handle == INVALID_HANDLE_VALUE) {
        return SENTINEL_WFP_CLIENT_ERR_OPEN_FAILED;
    }
    memset(out_metrics, 0, sizeof(*out_metrics));
    ok = DeviceIoControl(
        client->device_handle,
        IOCTL_SENTINEL_WFP_GET_METRICS,
        NULL,
        0,
        out_metrics,
        (DWORD)sizeof(*out_metrics),
        &bytes_returned,
        NULL
    );
    if (!ok) {
        return SENTINEL_WFP_CLIENT_ERR_IOCTL_FAILED;
    }
    if (bytes_returned < (DWORD)sizeof(*out_metrics)) {
        return SENTINEL_WFP_CLIENT_ERR_SHORT_READ;
    }
    return SENTINEL_WFP_CLIENT_OK;
}

#else

int sentinel_wfp_client_open(SentinelWfpClient* client) {
    if (client == NULL) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    client->connected = 0u;
    return SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED;
}

void sentinel_wfp_client_close(SentinelWfpClient* client) {
    if (client == NULL) {
        return;
    }
    client->device_fd = -1;
    client->connected = 0u;
}

int sentinel_wfp_client_set_policy(
    SentinelWfpClient* client,
    const SentinelWfpPolicyConfig* cfg
) {
    if (client == NULL || cfg == NULL) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    if (cfg->magic != SENTINEL_WFP_POLICY_CFG_MAGIC ||
        cfg->protocol_version != SENTINEL_WFP_PROTO_VERSION ||
        cfg->policy_version == 0u ||
        !sentinel_wfp_client_is_valid_mode(cfg->mode) ||
        cfg->service_timeout_ms == 0u ||
        cfg->service_timeout_ms > SENTINEL_WFP_MAX_TIMEOUT_MS) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    return SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED;
}

int sentinel_wfp_client_upsert_rule(
    SentinelWfpClient* client,
    const SentinelWfpIndicatorRule* rule
) {
    if (client == NULL || !validate_rule_before_send(rule)) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    return SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED;
}

int sentinel_wfp_client_remove_rule(
    SentinelWfpClient* client,
    uint32_t rule_id
) {
    if (client == NULL || rule_id == 0u) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    return SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED;
}

int sentinel_wfp_client_emergency_audit(SentinelWfpClient* client) {
    if (client == NULL) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    return SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED;
}

int sentinel_wfp_client_get_metrics(
    SentinelWfpClient* client,
    SentinelWfpMetrics* out_metrics
) {
    if (client == NULL || out_metrics == NULL) {
        return SENTINEL_WFP_CLIENT_ERR_INVALID_ARG;
    }
    memset(out_metrics, 0, sizeof(*out_metrics));
    return SENTINEL_WFP_CLIENT_ERR_UNSUPPORTED;
}

#endif
