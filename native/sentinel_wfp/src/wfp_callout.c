/*
 * Sentinel Windows Filtering Platform (WFP) Callout Contract Implementation
 * Clean-room GPL-3.0 Foundation for K4 ALE_AUTH_CONNECT V4/V6 inspection.
 *
 * Defaults strictly to SENTINEL_WFP_MODE_AUDIT so unverified rule updates
 * or disconnected service states fail-open without disrupting host networking.
 */

#include "wfp_callout_protocol.h"

static int sentinel_wfp_is_zero_ipv6(const uint8_t addr[16]) {
    uint32_t i;
    for (i = 0u; i < 16u; ++i) {
        if (addr[i] != 0u) {
            return 0;
        }
    }
    return 1;
}

static int sentinel_wfp_ipv6_equal(const uint8_t a[16], const uint8_t b[16]) {
    uint32_t i;
    for (i = 0u; i < 16u; ++i) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

static void sentinel_wfp_clear_rule(SentinelWfpIndicatorRule* rule) {
    uint32_t i;
    rule->match_type = 0u;
    rule->ipv4_be = 0u;
    for (i = 0u; i < 16u; ++i) {
        rule->ipv6[i] = 0u;
    }
    rule->port = 0u;
    rule->enabled = 0u;
    rule->rule_id = 0u;
}

void sentinel_wfp_state_init(
    SentinelWfpRuleTable* table,
    SentinelWfpMetrics* metrics
) {
    uint32_t i;
    if (table) {
        table->count = 0u;
        for (i = 0u; i < SENTINEL_WFP_MAX_RULES; ++i) {
            sentinel_wfp_clear_rule(&table->rules[i]);
        }
    }
    if (metrics) {
        metrics->events_inspected = 0u;
        metrics->audit_alerts = 0u;
        metrics->blocked_connections = 0u;
        metrics->timeout_permits = 0u;
        metrics->emergency_reverts = 0u;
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
    uint32_t i;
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
        for (i = 0u; i < table->count; ++i) {
            sentinel_wfp_clear_rule(&table->rules[i]);
        }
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
    } else if (rule->match_type == SENTINEL_WFP_MATCH_IPV6) {
        if (sentinel_wfp_is_zero_ipv6(rule->ipv6)) {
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

int sentinel_wfp_remove_rule(
    SentinelWfpRuleTable* table,
    SentinelWfpMetrics* metrics,
    uint32_t rule_id
) {
    uint32_t i;
    if (!table || !metrics || rule_id == 0u) {
        return 0;
    }
    for (i = 0u; i < table->count; ++i) {
        if (table->rules[i].rule_id == rule_id) {
            uint32_t last = table->count - 1u;
            if (i != last) {
                table->rules[i] = table->rules[last];
            }
            sentinel_wfp_clear_rule(&table->rules[last]);
            table->count = last;
            metrics->rule_count = table->count;
            return 1;
        }
    }
    return 0;
}

int sentinel_wfp_emergency_revert_audit(SentinelWfpMetrics* metrics) {
    if (!metrics) {
        return 0;
    }
    metrics->active_mode = SENTINEL_WFP_MODE_AUDIT;
    metrics->emergency_reverts += 1u;
    if (metrics->active_policy_version < 0xFFFFFFFFu) {
        metrics->active_policy_version += 1u;
    }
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
        if (!evt->is_ipv6 &&
            r->match_type == SENTINEL_WFP_MATCH_IPV4 &&
            evt->remote_ipv4_be == r->ipv4_be) {
            matched_rule = r->rule_id;
            break;
        }
        if (evt->is_ipv6 &&
            r->match_type == SENTINEL_WFP_MATCH_IPV6 &&
            sentinel_wfp_ipv6_equal(evt->remote_ipv6, r->ipv6)) {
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
#include <initguid.h>
#include <fwpsk.h>
#include <fwpmk.h>

/* {A6E5B88B-6B2F-4F24-93C2-8B9A0E31B710} */
DEFINE_GUID(
    SENTINEL_WFP_ALE_CONNECT_V4_CALLOUT,
    0xa6e5b88b, 0x6b2f, 0x4f24, 0x93, 0xc2, 0x8b, 0x9a, 0x0e, 0x31, 0xb7, 0x10
);

/* {D3F2A7C1-94B8-4D15-8A6E-2F4C7B109E24} */
DEFINE_GUID(
    SENTINEL_WFP_ALE_CONNECT_V6_CALLOUT,
    0xd3f2a7c1, 0x94b8, 0x4d15, 0x8a, 0x6e, 0x2f, 0x4c, 0x7b, 0x10, 0x9e, 0x24
);

typedef struct SentinelWfpDriverContext {
    PDEVICE_OBJECT device_object;
    UINT32 callout_id_v4;
    UINT32 callout_id_v6;
    BOOLEAN symlink_created;
    KSPIN_LOCK lock;
    SentinelWfpRuleTable table;
    SentinelWfpMetrics metrics;
} SentinelWfpDriverContext;

static SentinelWfpDriverContext g_wfp = {0};

static VOID SentinelWfpInitConnectEvent(SentinelWfpConnectEvent* evt) {
    RtlZeroMemory(evt, sizeof(*evt));
    evt->magic = SENTINEL_WFP_PROTO_MAGIC;
    evt->protocol_version = SENTINEL_WFP_PROTO_VERSION;
    evt->direction_outbound = 1u;
}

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
    KLOCK_QUEUE_HANDLE lock_handle;

    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!classifyOut || (classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0u) {
        return;
    }

    SentinelWfpInitConnectEvent(&evt);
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

    KeAcquireInStackQueuedSpinLock(&g_wfp.lock, &lock_handle);
    action = sentinel_wfp_classify_connect(&g_wfp.table, &g_wfp.metrics, &evt, &matched_rule);
    KeReleaseInStackQueuedSpinLock(&lock_handle);

    if (action == SENTINEL_WFP_ACTION_BLOCK) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        return;
    }
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static VOID NTAPI SentinelWfpClassifyV6(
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
    KLOCK_QUEUE_HANDLE lock_handle;

    UNREFERENCED_PARAMETER(layerData);
    UNREFERENCED_PARAMETER(classifyContext);
    UNREFERENCED_PARAMETER(filter);
    UNREFERENCED_PARAMETER(flowContext);

    if (!classifyOut || (classifyOut->rights & FWPS_RIGHT_ACTION_WRITE) == 0u) {
        return;
    }

    SentinelWfpInitConnectEvent(&evt);
    evt.is_ipv6 = 1u;
    evt.process_id = (inMetaValues && FWPS_IS_METADATA_FIELD_PRESENT(inMetaValues, FWPS_METADATA_FIELD_PROCESS_ID))
        ? (UINT32)inMetaValues->processId
        : 0u;
    if (inFixedValues &&
        inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value.byteArray16) {
        RtlCopyMemory(
            evt.remote_ipv6,
            inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_ADDRESS].value.byteArray16->byteArray16,
            16u
        );
    }
    evt.remote_port = inFixedValues
        ? inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_REMOTE_PORT].value.uint16
        : 0u;
    evt.protocol = inFixedValues
        ? inFixedValues->incomingValue[FWPS_FIELD_ALE_AUTH_CONNECT_V6_IP_PROTOCOL].value.uint8
        : 0u;

    KeAcquireInStackQueuedSpinLock(&g_wfp.lock, &lock_handle);
    action = sentinel_wfp_classify_connect(&g_wfp.table, &g_wfp.metrics, &evt, &matched_rule);
    KeReleaseInStackQueuedSpinLock(&lock_handle);

    if (action == SENTINEL_WFP_ACTION_BLOCK) {
        classifyOut->actionType = FWP_ACTION_BLOCK;
        classifyOut->rights &= ~FWPS_RIGHT_ACTION_WRITE;
        return;
    }
    classifyOut->actionType = FWP_ACTION_PERMIT;
}

static NTSTATUS NTAPI SentinelWfpNotify(
    FWPS_CALLOUT_NOTIFY_TYPE notifyType,
    const GUID* filterKey,
    FWPS_FILTER1* filter
) {
    UNREFERENCED_PARAMETER(notifyType);
    UNREFERENCED_PARAMETER(filterKey);
    UNREFERENCED_PARAMETER(filter);
    return STATUS_SUCCESS;
}

static NTSTATUS SentinelWfpDispatchCreateClose(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    UNREFERENCED_PARAMETER(DeviceObject);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    Irp->IoStatus.Information = 0u;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

static NTSTATUS SentinelWfpDispatchControl(PDEVICE_OBJECT DeviceObject, PIRP Irp) {
    PIO_STACK_LOCATION irp_sp = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0u;
    ULONG ioctl = irp_sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG in_len = irp_sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG out_len = irp_sp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID sys_buf = Irp->AssociatedIrp.SystemBuffer;
    KLOCK_QUEUE_HANDLE lock_handle;

    UNREFERENCED_PARAMETER(DeviceObject);

    switch (ioctl) {
        case IOCTL_SENTINEL_WFP_SET_POLICY:
            if (!sys_buf || in_len < sizeof(SentinelWfpPolicyConfig)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            KeAcquireInStackQueuedSpinLock(&g_wfp.lock, &lock_handle);
            status = sentinel_wfp_apply_policy(
                &g_wfp.table, &g_wfp.metrics, (const SentinelWfpPolicyConfig*)sys_buf
            ) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
            KeReleaseInStackQueuedSpinLock(&lock_handle);
            break;

        case IOCTL_SENTINEL_WFP_UPSERT_RULE:
            if (!sys_buf || in_len < sizeof(SentinelWfpIndicatorRule)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            KeAcquireInStackQueuedSpinLock(&g_wfp.lock, &lock_handle);
            status = sentinel_wfp_add_rule(
                &g_wfp.table, &g_wfp.metrics, (const SentinelWfpIndicatorRule*)sys_buf
            ) ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
            KeReleaseInStackQueuedSpinLock(&lock_handle);
            break;

        case IOCTL_SENTINEL_WFP_REMOVE_RULE:
            if (!sys_buf || in_len < sizeof(uint32_t)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            KeAcquireInStackQueuedSpinLock(&g_wfp.lock, &lock_handle);
            status = sentinel_wfp_remove_rule(
                &g_wfp.table, &g_wfp.metrics, *(const uint32_t*)sys_buf
            ) ? STATUS_SUCCESS : STATUS_NOT_FOUND;
            KeReleaseInStackQueuedSpinLock(&lock_handle);
            break;

        case IOCTL_SENTINEL_WFP_EMERGENCY_AUDIT:
            KeAcquireInStackQueuedSpinLock(&g_wfp.lock, &lock_handle);
            status = sentinel_wfp_emergency_revert_audit(&g_wfp.metrics)
                ? STATUS_SUCCESS : STATUS_UNSUCCESSFUL;
            KeReleaseInStackQueuedSpinLock(&lock_handle);
            break;

        case IOCTL_SENTINEL_WFP_GET_METRICS:
            if (!sys_buf || out_len < sizeof(SentinelWfpMetrics)) {
                status = STATUS_BUFFER_TOO_SMALL;
                break;
            }
            KeAcquireInStackQueuedSpinLock(&g_wfp.lock, &lock_handle);
            RtlCopyMemory(sys_buf, &g_wfp.metrics, sizeof(SentinelWfpMetrics));
            KeReleaseInStackQueuedSpinLock(&lock_handle);
            info = sizeof(SentinelWfpMetrics);
            status = STATUS_SUCCESS;
            break;

        default:
            status = STATUS_INVALID_DEVICE_REQUEST;
            break;
    }

    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

VOID DriverUnload(PDRIVER_OBJECT DriverObject) {
    UNICODE_STRING dos_name;

    if (g_wfp.callout_id_v6 != 0u) {
        FwpsCalloutUnregisterById0(g_wfp.callout_id_v6);
        g_wfp.callout_id_v6 = 0u;
    }
    if (g_wfp.callout_id_v4 != 0u) {
        FwpsCalloutUnregisterById0(g_wfp.callout_id_v4);
        g_wfp.callout_id_v4 = 0u;
    }
    if (g_wfp.symlink_created) {
        RtlInitUnicodeString(&dos_name, L"\\DosDevices\\SentinelWfp");
        IoDeleteSymbolicLink(&dos_name);
        g_wfp.symlink_created = FALSE;
    }
    if (g_wfp.device_object) {
        IoDeleteDevice(g_wfp.device_object);
        g_wfp.device_object = NULL;
    }
    UNREFERENCED_PARAMETER(DriverObject);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath) {
    UNICODE_STRING dev_name;
    UNICODE_STRING dos_name;
    FWPS_CALLOUT1 callout_v4 = {0};
    FWPS_CALLOUT1 callout_v6 = {0};
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);
    KeInitializeSpinLock(&g_wfp.lock);
    sentinel_wfp_state_init(&g_wfp.table, &g_wfp.metrics);

    RtlInitUnicodeString(&dev_name, L"\\Device\\SentinelWfp");
    RtlInitUnicodeString(&dos_name, L"\\DosDevices\\SentinelWfp");
    status = IoCreateDevice(
        DriverObject, 0u, &dev_name, FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN, FALSE, &g_wfp.device_object
    );
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = IoCreateSymbolicLink(&dos_name, &dev_name);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(g_wfp.device_object);
        g_wfp.device_object = NULL;
        return status;
    }
    g_wfp.symlink_created = TRUE;

    callout_v4.calloutKey = SENTINEL_WFP_ALE_CONNECT_V4_CALLOUT;
    callout_v4.classifyFn = SentinelWfpClassifyV4;
    callout_v4.notifyFn = SentinelWfpNotify;
    callout_v4.flowDeleteFn = NULL;

    status = FwpsCalloutRegister1(g_wfp.device_object, &callout_v4, &g_wfp.callout_id_v4);
    if (!NT_SUCCESS(status)) {
        DriverUnload(DriverObject);
        return status;
    }

    callout_v6.calloutKey = SENTINEL_WFP_ALE_CONNECT_V6_CALLOUT;
    callout_v6.classifyFn = SentinelWfpClassifyV6;
    callout_v6.notifyFn = SentinelWfpNotify;
    callout_v6.flowDeleteFn = NULL;

    status = FwpsCalloutRegister1(g_wfp.device_object, &callout_v6, &g_wfp.callout_id_v6);
    if (!NT_SUCCESS(status)) {
        DriverUnload(DriverObject);
        return status;
    }

    DriverObject->MajorFunction[IRP_MJ_CREATE] = SentinelWfpDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = SentinelWfpDispatchCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = SentinelWfpDispatchControl;
    DriverObject->DriverUnload = DriverUnload;
    return STATUS_SUCCESS;
}
#endif
