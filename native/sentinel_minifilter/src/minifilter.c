/*
 * Sentinel Security Suite — Telemetry-First Windows Filter Manager Minifilter
 *
 * Build target: Windows Driver Kit (WDK) x64 (`_KERNEL_MODE` defined).
 * Policy:
 *   - Observes bounded IRP_MJ_CREATE, IRP_MJ_SET_INFORMATION, and IRP_MJ_CLEANUP metadata.
 *   - Never performs YARA, hashing, archive parsing, or indefinite synchronous user-mode waits.
 *   - Defaults to TelemetryOnly (K1); ControlledEnforce applies strictly to bounded cached
 *     known-malicious verdicts with finite deadline timeout fallback.
 */

#include "minifilter_protocol.h"

#ifdef _KERNEL_MODE

#include <fltKernel.h>
#include <ntstrsafe.h>

#define SENTINEL_FILTER_PORT_NAME L"\\SentinelFilterPort"

typedef struct _SENTINEL_FILTER_GLOBALS {
    PFLT_FILTER Filter;
    PFLT_PORT ServerPort;
    PFLT_PORT ClientPort;
    FAST_MUTEX RingLock;
    KEVENT WakeEvent;
    KEVENT StopEvent;
    PVOID WorkerThread;
    SentinelMfRingBuffer Ring;
} SENTINEL_FILTER_GLOBALS;

static SENTINEL_FILTER_GLOBALS g_SentinelGlobals;

DRIVER_INITIALIZE DriverEntry;
KSTART_ROUTINE SentinelTelemetryWorkerThread;
NTSTATUS SentinelUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
NTSTATUS SentinelInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType
);
NTSTATUS SentinelInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags
);
NTSTATUS SentinelPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID* ConnectionPortCookie
);
VOID SentinelPortDisconnect(_In_opt_ PVOID ConnectionCookie);
FLT_POSTOP_CALLBACK_STATUS SentinelPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
);
FLT_POSTOP_CALLBACK_STATUS SentinelPostSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
);
FLT_POSTOP_CALLBACK_STATUS SentinelPostCleanup(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
);

static VOID SentinelRecordMetadataEvent(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ SentinelMfOperation Operation,
    _In_ ULONG ExtraFlags
) {
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    SentinelMfEventRecord* record = NULL;
    NTSTATUS status;
    LARGE_INTEGER now;
    ULONG copyChars = 0;
    int pushed = 0;

    if (KeGetCurrentIrql() > APC_LEVEL) {
        return;
    }
    if (FsRtlIsPagingFile(FltObjects->FileObject)) {
        return;
    }

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo
    );
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        return;
    }

    FltParseFileNameInformation(nameInfo);

    record = (SentinelMfEventRecord*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(SentinelMfEventRecord),
        SENTINEL_MF_POOL_TAG
    );
    if (record == NULL) {
        FltReleaseFileNameInformation(nameInfo);
        return;
    }

    RtlZeroMemory(record, sizeof(*record));
    KeQuerySystemTimePrecise(&now);

    record->magic = SENTINEL_MF_PROTO_MAGIC;
    record->protocol_version = SENTINEL_MF_PROTO_VERSION;
    record->operation = (uint32_t)Operation;
    record->flags = ExtraFlags;
    record->timestamp_utc_ns = (uint64_t)now.QuadPart * 100ULL;
    record->process_id = (uint32_t)(ULONG_PTR)PsGetCurrentProcessId();
    record->is_ads = (nameInfo->Stream.Length > 0) ? 1u : 0u;

    copyChars = nameInfo->Name.Length / sizeof(WCHAR);
    if (copyChars >= SENTINEL_MF_MAX_PATH_CHARS) {
        copyChars = SENTINEL_MF_MAX_PATH_CHARS - 1u;
    }
    if (copyChars > 0) {
        RtlCopyMemory(record->path_utf16, nameInfo->Name.Buffer, copyChars * sizeof(WCHAR));
        record->path_utf16[copyChars] = L'\0';
    }
    record->path_chars = (uint16_t)copyChars;

    /* IRP callback only enqueues into bounded non-paged ring buffer; never blocks on IPC. */
    ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
    pushed = sentinel_mf_ring_push(&g_SentinelGlobals.Ring, record);
    ExReleaseFastMutex(&g_SentinelGlobals.RingLock);

    ExFreePoolWithTag(record, SENTINEL_MF_POOL_TAG);
    FltReleaseFileNameInformation(nameInfo);

    if (pushed != 0) {
        KeSetEvent(&g_SentinelGlobals.WakeEvent, IO_NO_INCREMENT, FALSE);
    }
}

VOID SentinelTelemetryWorkerThread(_In_ PVOID StartContext) {
    PVOID waitObjects[2];
    SentinelMfEventRecord* record = NULL;
    UNREFERENCED_PARAMETER(StartContext);

    waitObjects[0] = &g_SentinelGlobals.StopEvent;
    waitObjects[1] = &g_SentinelGlobals.WakeEvent;

    record = (SentinelMfEventRecord*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(SentinelMfEventRecord),
        SENTINEL_MF_POOL_TAG
    );
    if (record == NULL) {
        PsTerminateSystemThread(STATUS_INSUFFICIENT_RESOURCES);
        return;
    }

    for (;;) {
        NTSTATUS waitStatus = KeWaitForMultipleObjects(
            2,
            waitObjects,
            WaitAny,
            Executive,
            KernelMode,
            FALSE,
            NULL,
            NULL
        );
        if (waitStatus == STATUS_WAIT_0) {
            break;
        }

        for (;;) {
            int hasRecord = 0;
            uint32_t deadlineMs = 75u;
            LARGE_INTEGER timeout;
            ULONG replyLen = 0;
            NTSTATUS sendStatus;

            if (KeReadStateEvent(&g_SentinelGlobals.StopEvent) != 0) {
                break;
            }

            if (g_SentinelGlobals.ClientPort == NULL || g_SentinelGlobals.Filter == NULL) {
                break;
            }

            ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
            hasRecord = sentinel_mf_ring_pop(&g_SentinelGlobals.Ring, record);
            if (g_SentinelGlobals.Ring.metrics.decision_deadline_ms > 0u) {
                deadlineMs = g_SentinelGlobals.Ring.metrics.decision_deadline_ms;
            }
            ExReleaseFastMutex(&g_SentinelGlobals.RingLock);

            if (hasRecord == 0) {
                break;
            }

            timeout.QuadPart = -10000LL * (LONGLONG)deadlineMs;
            sendStatus = FltSendMessage(
                g_SentinelGlobals.Filter,
                &g_SentinelGlobals.ClientPort,
                record,
                sizeof(*record),
                NULL,
                &replyLen,
                &timeout
            );
            if (!NT_SUCCESS(sendStatus)) {
                ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
                g_SentinelGlobals.Ring.metrics.port_send_failures += 1u;
                ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
            }
        }
    }

    ExFreePoolWithTag(record, SENTINEL_MF_POOL_TAG);
    PsTerminateSystemThread(STATUS_SUCCESS);
}

FLT_POSTOP_CALLBACK_STATUS SentinelPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
) {
    BOOLEAN isDir = FALSE;
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);

    if (!NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Status == STATUS_REPARSE) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (NT_SUCCESS(FltIsDirectory(FltObjects->FileObject, FltObjects->Instance, &isDir)) && isDir) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    SentinelRecordMetadataEvent(Data, FltObjects, SENTINEL_MF_OP_CREATE, 0u);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_POSTOP_CALLBACK_STATUS SentinelPostSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
) {
    FILE_INFORMATION_CLASS infoClass;
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);

    if (!NT_SUCCESS(Data->IoStatus.Status)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (infoClass == FileRenameInformation || infoClass == FileRenameInformationEx) {
        SentinelRecordMetadataEvent(Data, FltObjects, SENTINEL_MF_OP_RENAME, 0x04u);
    } else if (infoClass == FileDispositionInformation || infoClass == FileDispositionInformationEx) {
        SentinelRecordMetadataEvent(Data, FltObjects, SENTINEL_MF_OP_DELETE, 0u);
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_POSTOP_CALLBACK_STATUS SentinelPostCleanup(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
) {
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);

    if (FlagOn(FltObjects->FileObject->Flags, FO_FILE_MODIFIED)) {
        SentinelRecordMetadataEvent(Data, FltObjects, SENTINEL_MF_OP_CLEANUP_MODIFIED, 0x02u);
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}

NTSTATUS SentinelInstanceSetup(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
    _In_ DEVICE_TYPE VolumeDeviceType,
    _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType
) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);

    if (VolumeFilesystemType == FLT_FSTYPE_RAW || VolumeFilesystemType == FLT_FSTYPE_MUP) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }
    return STATUS_SUCCESS;
}

NTSTATUS SentinelInstanceQueryTeardown(
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags
) {
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

NTSTATUS SentinelPortConnect(
    _In_ PFLT_PORT ClientPort,
    _In_opt_ PVOID ServerPortCookie,
    _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
    _In_ ULONG SizeOfContext,
    _Outptr_result_maybenull_ PVOID* ConnectionPortCookie
) {
    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionPortCookie = NULL;
    g_SentinelGlobals.ClientPort = ClientPort;
    KeSetEvent(&g_SentinelGlobals.WakeEvent, IO_NO_INCREMENT, FALSE);
    return STATUS_SUCCESS;
}

VOID SentinelPortDisconnect(_In_opt_ PVOID ConnectionCookie) {
    UNREFERENCED_PARAMETER(ConnectionCookie);
    if (g_SentinelGlobals.ClientPort != NULL) {
        FltCloseClientPort(g_SentinelGlobals.Filter, &g_SentinelGlobals.ClientPort);
        g_SentinelGlobals.ClientPort = NULL;
    }
}

NTSTATUS SentinelUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags) {
    UNREFERENCED_PARAMETER(Flags);
    if (g_SentinelGlobals.ServerPort != NULL) {
        FltCloseCommunicationPort(g_SentinelGlobals.ServerPort);
        g_SentinelGlobals.ServerPort = NULL;
    }
    KeSetEvent(&g_SentinelGlobals.StopEvent, IO_NO_INCREMENT, FALSE);
    if (g_SentinelGlobals.WorkerThread != NULL) {
        KeWaitForSingleObject(
            g_SentinelGlobals.WorkerThread,
            Executive,
            KernelMode,
            FALSE,
            NULL
        );
        ObDereferenceObject(g_SentinelGlobals.WorkerThread);
        g_SentinelGlobals.WorkerThread = NULL;
    }
    if (g_SentinelGlobals.Filter != NULL) {
        FltUnregisterFilter(g_SentinelGlobals.Filter);
        g_SentinelGlobals.Filter = NULL;
    }
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    { IRP_MJ_CREATE, 0, NULL, SentinelPostCreate },
    { IRP_MJ_SET_INFORMATION, 0, NULL, SentinelPostSetInformation },
    { IRP_MJ_CLEANUP, 0, NULL, SentinelPostCleanup },
    { IRP_MJ_OPERATION_END }
};

static const FLT_REGISTRATION g_FilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    g_Callbacks,
    SentinelUnload,
    SentinelInstanceSetup,
    SentinelInstanceQueryTeardown,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL
};

NTSTATUS DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath
) {
    NTSTATUS status;
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    OBJECT_ATTRIBUTES threadOa;
    UNICODE_STRING portName;
    HANDLE threadHandle = NULL;

    UNREFERENCED_PARAMETER(RegistryPath);

    RtlZeroMemory(&g_SentinelGlobals, sizeof(g_SentinelGlobals));
    ExInitializeFastMutex(&g_SentinelGlobals.RingLock);
    KeInitializeEvent(&g_SentinelGlobals.WakeEvent, SynchronizationEvent, FALSE);
    KeInitializeEvent(&g_SentinelGlobals.StopEvent, NotificationEvent, FALSE);
    sentinel_mf_ring_init(&g_SentinelGlobals.Ring);

    status = FltRegisterFilter(DriverObject, &g_FilterRegistration, &g_SentinelGlobals.Filter);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        RtlInitUnicodeString(&portName, SENTINEL_FILTER_PORT_NAME);
        InitializeObjectAttributes(
            &oa,
            &portName,
            OBJ_KERNEL_HANDLE | OBJ_CASE_INSENSITIVE,
            NULL,
            sd
        );
        status = FltCreateCommunicationPort(
            g_SentinelGlobals.Filter,
            &g_SentinelGlobals.ServerPort,
            &oa,
            NULL,
            SentinelPortConnect,
            SentinelPortDisconnect,
            NULL,
            1
        );
        FltFreeSecurityDescriptor(sd);
    }

    if (!NT_SUCCESS(status)) {
        SentinelUnload(0);
        return status;
    }

    InitializeObjectAttributes(&threadOa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    status = PsCreateSystemThread(
        &threadHandle,
        THREAD_ALL_ACCESS,
        &threadOa,
        NULL,
        NULL,
        SentinelTelemetryWorkerThread,
        NULL
    );
    if (!NT_SUCCESS(status)) {
        SentinelUnload(0);
        return status;
    }

    status = ObReferenceObjectByHandle(
        threadHandle,
        THREAD_ALL_ACCESS,
        *PsThreadType,
        KernelMode,
        &g_SentinelGlobals.WorkerThread,
        NULL
    );
    ZwClose(threadHandle);
    if (!NT_SUCCESS(status)) {
        SentinelUnload(0);
        return status;
    }

    status = FltStartFiltering(g_SentinelGlobals.Filter);
    if (!NT_SUCCESS(status)) {
        SentinelUnload(0);
    }
    return status;
}

#else

/* Host compilation translation unit sanity check for non-WDK environments. */
int sentinel_minifilter_host_contract_version(void) {
    return (int)SENTINEL_MF_PROTO_VERSION;
}

#endif
