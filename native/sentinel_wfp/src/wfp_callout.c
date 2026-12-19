/*
 * Sentinel Windows Filtering Platform (WFP) Callout Contract Implementation
 * Clean-room GPL-3.0 Foundation for K4 ALE_AUTH_CONNECT inspection.
 *
 * Defaults strictly to SENTINEL_WFP_MODE_AUDIT so unverified rule updates
 * or disconnected service states fail-open without disrupting host networking.
 */

#include "wfp_callout_protocol.h"

void sentinel_wfp_state_init(
    SentinelWfpRuleTable* table,
    SentinelWfpMetrics* metrics
) {
    uint32_t i;
    if (table) {
        table->count = 0u;
        for (i = 0u; i < SENTINEL_WFP_MAX_RULES; ++i) {
            table->rules[i].match_type = 0u;
            table->rules[i].ipv4_be = 0u;
            table->rules[i].port = 0u;
            table->rules[i].enabled = 0u;
            table->rules[i].rule_id = 0u;
        }
    }
    if (metrics) {
        metrics->events_inspected = 0u;
        metrics->audit_alerts = 0u;
        metrics->blocked_connections = 0u;
        metrics->timeout_permits = 0u;
        metrics->active_mode = SENTINEL_WFP_MODE_AUDIT;
        metrics->active_policy_version = 1u;
        metrics->service_connected = 0u;
        metrics->rule_count = 0u;
    }
}

int sentinel_wfp_apply_policy(
    SentinelWfpRuleTable* table,
    SentinelWfpMetrics* metrics,
    const SentinelWfpPolicyConfig* cfg
) {
    if (!table || !metrics || !cfg) {
        return 0;
    }
    if (cfg->magic != SENTINEL_WFP_POLICY_CFG_MAGIC ||
        cfg->protocol_version != SENTINEL_WFP_PROTO_VERSION) {
        return 0;
    }
    if (cfg->policy_version == 0u ||
        cfg->policy_version < metrics->active_policy_version) {
        return 0;
    }
    if (cfg->mode < SENTINEL_WFP_MODE_TELEMETRY_ONLY ||
        cfg->mode > SENTINEL_WFP_MODE_CONTROLLED_BLOCK) {
        return 0;
    }
    if (cfg->service_timeout_ms < 10u ||
        cfg->service_timeout_ms > SENTINEL_WFP_MAX_TIMEOUT_MS) {
        return 0;
    }
    if (cfg->policy_version > metrics->active_policy_version) {
        table->count = 0u;
        metrics->rule_count = 0u;
    }
    metrics->active_mode = cfg->mode;
    metrics->active_policy_version = cfg->policy_version;
    return 1;
}

int sentinel_wfp_add_rule(
    SentinelWfpRuleTable* table,
    SentinelWfpMetrics* metrics,
    const SentinelWfpIndicatorRule* rule
) {
    uint32_t i;
    if (!table || !metrics || !rule) {
        return 0;
    }
    if (rule->rule_id == 0u) {
        return 0;
    }
    if (rule->match_type == SENTINEL_WFP_MATCH_PORT) {
        if (rule->port == 0u) {
            return 0;
        }
    } else if (rule->match_type == SENTINEL_WFP_MATCH_IPV4) {
        if (rule->ipv4_be == 0u) {
            return 0;
        }
    } else {
        return 0;
    }

    for (i = 0u; i < table->count; ++i) {
        if (table->rules[i].rule_id == rule->rule_id) {
            table->rules[i] = *rule;
            return 1;
        }
    }
    if (table->count >= SENTINEL_WFP_MAX_RULES) {
        return 0;
    }
    table->rules[table->count] = *rule;
    table->count += 1u;
    metrics->rule_count = table->count;
    return 1;
}

SentinelWfpAction sentinel_wfp_classify_connect(
    const SentinelWfpRuleTable* table,
    SentinelWfpMetrics* metrics,
    const SentinelWfpConnectEvent* evt,
    uint32_t* out_matched_rule_id
) {
    uint32_t i;
    uint32_t matched_rule = 0u;

    if (out_matched_rule_id) {
        *out_matched_rule_id = 0u;
    }
    if (!table || !metrics || !evt) {
        return SENTINEL_WFP_ACTION_PERMIT;
    }
    if (evt->magic != SENTINEL_WFP_PROTO_MAGIC ||
        evt->protocol_version != SENTINEL_WFP_PROTO_VERSION ||
        evt->process_id == 0u) {
        return SENTINEL_WFP_ACTION_PERMIT;
    }

    metrics->events_inspected += 1u;

    if (metrics->active_mode == SENTINEL_WFP_MODE_TELEMETRY_ONLY) {
        return SENTINEL_WFP_ACTION_PERMIT;
    }
    if (!metrics->service_connected &&
        metrics->active_mode != SENTINEL_WFP_MODE_CONTROLLED_BLOCK) {
        metrics->timeout_permits += 1u;
        return SENTINEL_WFP_ACTION_PERMIT;
    }

    for (i = 0u; i < table->count; ++i) {
        const SentinelWfpIndicatorRule* r = &table->rules[i];
        if (!r->enabled) {
            continue;
        }
        if (r->match_type == SENTINEL_WFP_MATCH_PORT &&
            evt->remote_port == r->port) {
            matched_rule = r->rule_id;
            break;
        }
        if (r->match_type == SENTINEL_WFP_MATCH_IPV4 &&
            evt->remote_ipv4_be == r->ipv4_be) {
            matched_rule = r->rule_id;
            break;
        }
    }

    if (matched_rule == 0u) {
        return SENTINEL_WFP_ACTION_PERMIT;
    }
    if (out_matched_rule_id) {
        *out_matched_rule_id = matched_rule;
    }
    if (metrics->active_mode == SENTINEL_WFP_MODE_CONTROLLED_BLOCK &&
        metrics->service_connected) {
        metrics->blocked_connections += 1u;
        return SENTINEL_WFP_ACTION_BLOCK;
    }
    metrics->audit_alerts += 1u;
    if (!metrics->service_connected) {
        metrics->timeout_permits += 1u;
        return SENTINEL_WFP_ACTION_PERMIT;
    }
    return SENTINEL_WFP_ACTION_AUDIT_ALERT;
}

#ifdef SENTINEL_WDK_BUILD
#ifndef NDIS630
#define NDIS630
#endif
#include <fwpsk.h>
#include <fwpmk.h>

/* {A6E5B88B-6B2F-4F24-93C2-8B9A0E31B710} */
DEFINE_GUID(
    SENTINEL_WFP_ALE_CONNECT_V4_CALLOUT,
    0xa6e5b88b, 0x6b2f, 0x4f24, 0x93, 0xc2, 0x8b, 0x9a, 0x0e, 0x31, 0xb7, 0x10
);

typedef struct SentinelWfpDriverContext {
    PDEVICE_OBJECT device_object;
    UINT32 callout_id_v4;
    SentinelWfpRuleTable table;
    SentinelWfpMetrics metrics;
} SentinelWfpDriverContext;

static SentinelWfpDriverContext g_wfp = {0};

static VOID NTAPI SentinelWfpClassifyV4(
    const FWPS_INCOMING_VALUES0* inFixedValues,
    const FWPS_INCOMING_METADATA_VALUES0* inMetaValues,
    VOID* layerData,
    const void* classifyContext,
    const FWPS_FILTER1* filter,
    UINT64 flowContext,
    FWPS_CLASSIFY_OUT0* classifyOut
) {
    SentinelWfpConnectEvent evt;
    UINT32 matched_rule = 0u;
    SentinelWfpAction action;

    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!classifyOut || (classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0u) {
        return;
    }

    evt.magic = SENTINEL_WFP_PROTO_MAGIC;
    evt.protocol_version = SENTINEL_WFP_PROTO_VERSION;
    evt.timestamp_utc_ns = 0ULL;
    evt.create_time_100ns = 0ULL;
    evt.process_id = (inMetaValues && FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID))
        ? (UINT32)inMetaValues->processId
        : 0u;
    evt.remote_ipv4_be = inFixedValues
        ? inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS].value.uint32
        : 0u;
    evt.remote_port = inFixedValues
        ? inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT].value.uint16
        : 0u;
    evt.protocol = inFixedValues
        ? inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL].value.uint8
        : 0u;
    evt.direction_outbound = 1u;
    evt.flags = 0u;
    evt.flow_id = 0ULL;

    action = sentinel_wfp_classify_connect(&g_wfp.table, &g_wfp.metrics, &evt, &matched_rule);
    if (action == SENTINEL_WFP_ACTION_BLOCK) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        return;
    }
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static NTSTATUS NTAPI SentinelWfpNotifyV4(
    FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    const GUID* filterKey,
    FWPS_FILTER1* filter
) {
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    if (g_wfp.callout_id_v4 != 0u) {
        FwpsCalloutUnregisterById0(g_wfp.callout_id_v4);
        g_wfp.callout_id_v4 = 0u;
    }
    if (g_wfp.device_object) {
        IoDeleteDevice(g_wfp.device_object);
        g_wfp.device_object = NULL;
    }
    UNREFERENCED_PARAMETER(DriverObject);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNICODE_STRING dev_name;
    FWPS_CALLOUT1 callout = {0};
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);
    sentinel_wfp_state_init(&g_wfp.table, &g_wfp.metrics);

    RtlInitUnicodeString(&dev_name, L"\\Device\\SentinelWfp");
    status = IoCreateDevice(
        DriverObject, 0u, &dev_name, FILE_DEVICE_UNKNOWN, 0u, FALSE, &g_wfp.device_object
    );
    if (!NT_SUCCESS(status)) {
        return status;
    }

    callout.calloutKey = SENTINEL_WFP_ALE_CONNECT_V4_CALLOUT;
    callout.classifyFn = SentinelWfpClassifyV4;
    callout.notifyFn = SentinelWfpNotifyV4;
    callout.flowDeleteFn = NULL;

    status = FwpsCalloutRegister1(g_wfp.device_object, &callout, &g_wfp.callout_id_v4);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_wfp.device_object);
        g_wfp.device_object = NULL;
        return status;
    }

    DriverObject->DriverUnload = DriverUnload;
    return STATUS_SUCCESS;
}
#endif
