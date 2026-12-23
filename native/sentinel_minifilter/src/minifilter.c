/*
 * Sentinel Security Suite — Telemetry-First Windows Filter Manager Minifilter
 *
 * Build target: Windows Driver Kit (WDK) x64 (`SENTINEL_WDK_BUILD` defined).
 * Policy:
 *   - Observes bounded IRP_MJ_CREATE, IRP_MJ_SET_INFORMATION, and IRP_MJ_CLEANUP metadata.
 *   - Never performs YARA, hashing, archive parsing, or indefinite synchronous user-mode waits.
 *   - Defaults to TelemetryOnly (K1); ControlledEnforce applies strictly to bounded cached
 *     known-malicious verdicts with finite deadline timeout fallback.
 */

#include "minifilter_protocol.h"

#ifdef SENTINEL_WDK_BUILD

#include <fltKernel.h>
#include <ntstrsafe.h>

#define SENTINEL_FILTER_PORT_NAME L"\\SentinelFilterPort"

typedef struct _SENTINEL_FILTER_GLOBALS {
    PFLT_FILTER Filter;
    PFLT_PORT ServerPort;
    PFLT_PORT ClientPort;
    PVOID ObRegistrationHandle;
    LARGE_INTEGER CmCookie;
    BOOLEAN CmRegistered;
    BOOLEAN ProcessNotifyRegistered;
    BOOLEAN ImageNotifyRegistered;
    FAST_MUTEX PortLock;
    FAST_MUTEX RingLock;
    KEVENT WakeEvent;
    KEVENT StopEvent;
    PVOID WorkerThread;
    volatile LONG ActiveSends;
    volatile LONG Stopping;
    SentinelMfRingBuffer Ring;
    SentinelMfVerdictCache VerdictCache;
    SentinelMfSurfacePolicy SurfacePolicy;
    SentinelMfDefenderStats DefenderStats;
} SENTINEL_FILTER_GLOBALS;

static SENTINEL_FILTER_GLOBALS g_SentinelGlobals;

static VOID SentinelRecordMetadataEvent(
    _In_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ SentinelMfOperation Operation,
    _In_ ULONG ExtraFlags,
    _In_ uint64_t FileSizeBytes,
    _In_ uint64_t MtimeNs,
    _In_ uint32_t IsReparsePoint
);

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
NTSTATUS SentinelPortMessageNotify(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength
);
FLT_PREOP_CALLBACK_STATUS SentinelPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);
FLT_POSTOP_CALLBACK_STATUS SentinelPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
);
FLT_PREOP_CALLBACK_STATUS SentinelPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
);

FLT_POSTOP_CALLBACK_STATUS SentinelPostWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
) {
    UNREFERENCED_PARAMETER(CompletionContext);

    /*
     * Post-operation callbacks may be drained during teardown or invoked at
     * DISPATCH_LEVEL. Do not inspect callback data or call name/query APIs then.
     * Telemetry is best-effort; dropping it is safer than touching pageable state.
     */
    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) ||
        KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (NT_SUCCESS(Data->IoStatus.Status) && Data->IoStatus.Information > 0u) {
        SentinelRecordMetadataEvent(Data, FltObjects, SENTINEL_MF_OP_WRITE, 0u, 0u, 0u, 0u);
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}

FLT_PREOP_CALLBACK_STATUS SentinelPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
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
    _In_ ULONG ExtraFlags,
    _In_ uint64_t FileSizeBytes,
    _In_ uint64_t MtimeNs,
    _In_ uint32_t IsReparsePoint
) {
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    SentinelMfEventRecord* record = NULL;
    NTSTATUS status;
    LARGE_INTEGER now;
    ULONG copyChars = 0;
    int pushed = 0;

    if (InterlockedCompareExchange(&g_SentinelGlobals.Stopping, 0, 0) != 0) {
        return;
    }
    if (KeGetCurrentIrql() > APC_LEVEL) {
        return;
    }
    if (FltObjects == NULL || FltObjects->FileObject == NULL) {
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
    {
        PEPROCESS requestorProcess = FltGetRequestorProcess(Data);
        if (requestorProcess != NULL) {
            record->process_id = (uint32_t)(ULONG_PTR)PsGetProcessId(requestorProcess);
            record->create_time_100ns =
                (uint64_t)PsGetProcessCreateTimeQuadPart(requestorProcess);
        } else {
            record->process_id = (uint32_t)(ULONG_PTR)PsGetCurrentProcessId();
        }
    }
    record->volume_serial = 0u;
    record->file_size_bytes = FileSizeBytes;
    record->mtime_ns = MtimeNs;
    record->is_reparse_point = IsReparsePoint;
    record->is_ads = (nameInfo->Stream.Length > 0) ? 1u : 0u;

    copyChars = (ULONG)(nameInfo->Name.Length / sizeof(WCHAR));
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

static VOID SentinelEnqueueUnicodePathEvent(
    _In_opt_ PCUNICODE_STRING ImagePath,
    _In_ SentinelMfOperation Operation,
    _In_ ULONG Flags,
    _In_ uint32_t ProcessId,
    _In_ uint64_t CreateTime100ns,
    _In_ uint32_t ParentProcessId
) {
    SentinelMfEventRecord* record = NULL;
    LARGE_INTEGER now;
    ULONG copyChars = 0;
    int pushed = 0;

    if (InterlockedCompareExchange(&g_SentinelGlobals.Stopping, 0, 0) != 0 ||
        KeGetCurrentIrql() > APC_LEVEL) {
        return;
    }

    record = (SentinelMfEventRecord*)ExAllocatePool2(
        POOL_FLAG_NON_PAGED,
        sizeof(SentinelMfEventRecord),
        SENTINEL_MF_POOL_TAG
    );
    if (record == NULL) {
        return;
    }

    RtlZeroMemory(record, sizeof(*record));
    KeQuerySystemTimePrecise(&now);
    record->magic = SENTINEL_MF_PROTO_MAGIC;
    record->protocol_version = SENTINEL_MF_PROTO_VERSION;
    record->operation = (uint32_t)Operation;
    record->flags = Flags;
    record->timestamp_utc_ns = (uint64_t)now.QuadPart * 100ULL;
    record->create_time_100ns = CreateTime100ns;
    record->process_id = ProcessId;
    record->parent_process_id = ParentProcessId;

    if (ImagePath != NULL && ImagePath->Buffer != NULL && ImagePath->Length > 0) {
        copyChars = (ULONG)(ImagePath->Length / sizeof(WCHAR));
        if (copyChars >= SENTINEL_MF_MAX_PATH_CHARS) {
            copyChars = SENTINEL_MF_MAX_PATH_CHARS - 1u;
        }
        if (copyChars > 0) {
            RtlCopyMemory(record->path_utf16, ImagePath->Buffer, copyChars * sizeof(WCHAR));
            record->path_utf16[copyChars] = L'\0';
        }
    } else {
        copyChars = 1u;
        record->path_utf16[0] = L'?';
        record->path_utf16[1] = L'\0';
    }
    record->path_chars = (uint16_t)copyChars;

    ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
    pushed = sentinel_mf_ring_push(&g_SentinelGlobals.Ring, record);
    ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
    ExFreePoolWithTag(record, SENTINEL_MF_POOL_TAG);

    if (pushed != 0) {
        KeSetEvent(&g_SentinelGlobals.WakeEvent, IO_NO_INCREMENT, FALSE);
    }
}

static VOID SentinelProcessCreateNotify(
    _Inout_ PEPROCESS Process,
    _In_ HANDLE ProcessId,
    _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo
) {
    uint32_t pid = (uint32_t)(ULONG_PTR)ProcessId;
    uint64_t createTime = 0u;
    if (InterlockedCompareExchange(&g_SentinelGlobals.Stopping, 0, 0) != 0) {
        return;
    }
    createTime = (uint64_t)PsGetProcessCreateTimeQuadPart(Process);
    if (CreateInfo == NULL) {
        SentinelEnqueueUnicodePathEvent(
            NULL, SENTINEL_MF_OP_PROCESS_EXIT, 0u, pid, createTime, 0u
        );
        return;
    }
    ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
    g_SentinelGlobals.DefenderStats.process_create_events += 1u;
    ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
    SentinelEnqueueUnicodePathEvent(
        CreateInfo->ImageFileName,
        SENTINEL_MF_OP_PROCESS_CREATE,
        0x01u,
        pid,
        createTime,
        (uint32_t)(ULONG_PTR)CreateInfo->ParentProcessId
    );
}

static VOID SentinelLoadImageNotify(
    _In_opt_ PUNICODE_STRING FullImageName,
    _In_ HANDLE ProcessId,
    _In_ PIMAGE_INFO ImageInfo
) {
    if (InterlockedCompareExchange(&g_SentinelGlobals.Stopping, 0, 0) != 0 ||
        (ImageInfo != NULL && ImageInfo->SystemModeImage)) {
        return;
    }
    {
        PEPROCESS process = NULL;
        uint64_t createTime = 0u;
        NTSTATUS lookupStatus = PsLookupProcessByProcessId(ProcessId, &process);
        if (!NT_SUCCESS(lookupStatus)) {
            return;
        }
        createTime = (uint64_t)PsGetProcessCreateTimeQuadPart(process);
        ObDereferenceObject(process);
        ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
        g_SentinelGlobals.DefenderStats.image_load_events += 1u;
        ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
        SentinelEnqueueUnicodePathEvent(
            FullImageName,
            SENTINEL_MF_OP_IMAGE_LOAD,
            (ULONG)SENTINEL_MF_FLAG_IMAGE_LOAD,
            (uint32_t)(ULONG_PTR)ProcessId,
            createTime,
            0u
        );
    }
}

static OB_PREOP_CALLBACK_STATUS SentinelObPreProcessCallback(
    _In_ PVOID RegistrationContext,
    _Inout_ POB_PRE_OPERATION_INFORMATION OperationInfo
) {
    uint32_t protectedPid = 0u;
    uint32_t targetPid = 0u;
    uint32_t callerPid = 0u;
    UNREFERENCED_PARAMETER(RegistrationContext);

    if (InterlockedCompareExchange(&g_SentinelGlobals.Stopping, 0, 0) != 0 ||
        OperationInfo == NULL || OperationInfo->ObjectType != *PsProcessType ||
        OperationInfo->KernelHandle) {
        return OB_PREOP_SUCCESS;
    }
    ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
    protectedPid = g_SentinelGlobals.DefenderStats.protected_service_pid;
    ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
    if (protectedPid == 0u) {
        return OB_PREOP_SUCCESS;
    }
    targetPid = (uint32_t)(ULONG_PTR)PsGetProcessId((PEPROCESS)OperationInfo->Object);
    callerPid = (uint32_t)(ULONG_PTR)PsGetCurrentProcessId();
    if (targetPid != protectedPid || callerPid == protectedPid || callerPid <= 4u) {
        return OB_PREOP_SUCCESS;
    }

    if (OperationInfo->Operation == OB_OPERATION_HANDLE_CREATE ||
        OperationInfo->Operation == OB_OPERATION_HANDLE_DUPLICATE) {
        PACCESS_MASK desired = (OperationInfo->Operation == OB_OPERATION_HANDLE_CREATE)
            ? &OperationInfo->Parameters->CreateHandleInformation.DesiredAccess
            : &OperationInfo->Parameters->DuplicateHandleInformation.DesiredAccess;
        uint32_t stripped = 0u;
        if (sentinel_mf_should_strip_handle_access(1u, 0u, (uint32_t)(*desired), &stripped)) {
            *desired = (ACCESS_MASK)stripped;
            ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
            g_SentinelGlobals.DefenderStats.ob_stripped_attempts += 1u;
            ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
        }
    }
    return OB_PREOP_SUCCESS;
}

static NTSTATUS SentinelRegistryCallback(
    _In_ PVOID CallbackContext,
    _In_opt_ PVOID Argument1,
    _In_opt_ PVOID Argument2
) {
    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PVOID keyObject = NULL;
    PCUNICODE_STRING keyName = NULL;
    NTSTATUS status;
    uint32_t callerPid = (uint32_t)(ULONG_PTR)PsGetCurrentProcessId();
    uint32_t protectedPid = 0u;
    uint32_t activeMode = SENTINEL_MF_MODE_TELEMETRY_ONLY;
    int releaseKeyId = 0;
    UNREFERENCED_PARAMETER(CallbackContext);

    if (InterlockedCompareExchange(&g_SentinelGlobals.Stopping, 0, 0) != 0 ||
        KeGetCurrentIrql() > APC_LEVEL ||
        Argument2 == NULL || ExGetPreviousMode() == KernelMode) {
        return STATUS_SUCCESS;
    }

    switch (notifyClass) {
    case RegNtPreSetValueKey:
        keyObject = ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreDeleteValueKey:
        keyObject = ((PREG_DELETE_VALUE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreDeleteKey:
        keyObject = ((PREG_DELETE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreRenameKey:
        keyObject = ((PREG_RENAME_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreSetKeySecurity:
        keyObject = ((PREG_SET_KEY_SECURITY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreCreateKeyEx:
        keyName = ((PREG_CREATE_KEY_INFORMATION_V1)Argument2)->CompleteName;
        break;
    default:
        return STATUS_SUCCESS;
    }

    if (keyName == NULL) {
        if (keyObject == NULL) {
            return STATUS_SUCCESS;
        }
        status = CmCallbackGetKeyObjectIDEx(
            &g_SentinelGlobals.CmCookie,
            keyObject,
            NULL,
            &keyName,
            0
        );
        if (!NT_SUCCESS(status) || keyName == NULL) {
            return STATUS_SUCCESS;
        }
        releaseKeyId = 1;
    }

    {
        int isProtected = sentinel_mf_is_protected_registry_key(
            (const uint16_t*)keyName->Buffer,
            (uint16_t)(keyName->Length / sizeof(WCHAR))
        );
        if (isProtected) {
            PEPROCESS curProc = PsGetCurrentProcess();
            uint64_t createTime = (curProc != NULL) ? (uint64_t)PsGetProcessCreateTimeQuadPart(curProc) : 0u;
            SentinelEnqueueUnicodePathEvent(
                keyName,
                SENTINEL_MF_OP_REGISTRY_PROTECT,
                (ULONG)SENTINEL_MF_FLAG_PROCESS_PROTECT,
                callerPid,
                createTime,
                0u
            );
        }
        if (releaseKeyId) {
            CmCallbackReleaseKeyObjectIDEx(keyName);
        }
        if (isProtected) {
            uint32_t regEnabled = 0u;
            uint32_t killActive = 0u;
            ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
            activeMode = g_SentinelGlobals.Ring.metrics.active_mode;
            protectedPid = g_SentinelGlobals.DefenderStats.protected_service_pid;
            regEnabled = (g_SentinelGlobals.SurfacePolicy.enabled_surfaces & SENTINEL_MF_SURFACE_REGISTRY);
            killActive = g_SentinelGlobals.SurfacePolicy.kill_switch_active;
            ExReleaseFastMutex(&g_SentinelGlobals.RingLock);

            if (killActive || sentinel_mf_is_hard_allowlisted_caller(callerPid, protectedPid)) {
                return STATUS_SUCCESS;
            }
            if (activeMode == SENTINEL_MF_MODE_CONTROLLED_ENFORCE && regEnabled != 0u) {
                ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
                g_SentinelGlobals.DefenderStats.cm_registry_blocks += 1u;
                ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
                return STATUS_ACCESS_DENIED;
            }
        }
    }
    return STATUS_SUCCESS;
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
            PFLT_PORT localPort = NULL;
            PFLT_FILTER filterRef = NULL;

            if (KeReadStateEvent(&g_SentinelGlobals.StopEvent) != 0 ||
                InterlockedCompareExchange(&g_SentinelGlobals.Stopping, 0, 0) != 0) {
                break;
            }

            ExAcquireFastMutex(&g_SentinelGlobals.PortLock);
            localPort = g_SentinelGlobals.ClientPort;
            filterRef = g_SentinelGlobals.Filter;
            if (localPort != NULL && filterRef != NULL) {
                InterlockedIncrement(&g_SentinelGlobals.ActiveSends);
            }
            ExReleaseFastMutex(&g_SentinelGlobals.PortLock);

            if (localPort == NULL || filterRef == NULL) {
                break;
            }

            ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
            hasRecord = sentinel_mf_ring_pop(&g_SentinelGlobals.Ring, record);
            if (g_SentinelGlobals.Ring.metrics.decision_deadline_ms > 0u) {
                deadlineMs = g_SentinelGlobals.Ring.metrics.decision_deadline_ms;
            }
            ExReleaseFastMutex(&g_SentinelGlobals.RingLock);

            if (hasRecord == 0) {
                InterlockedDecrement(&g_SentinelGlobals.ActiveSends);
                break;
            }

            timeout.QuadPart = -10000LL * (LONGLONG)deadlineMs;
            sendStatus = FltSendMessage(
                filterRef,
                &localPort,
                record,
                sizeof(*record),
                NULL,
                &replyLen,
                &timeout
            );
            InterlockedDecrement(&g_SentinelGlobals.ActiveSends);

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

static uint32_t SentinelGetTickMs32(void) {
    ULONG64 qpcTime = 0;
    ULONGLONG ticks = KeQueryInterruptTimePrecise(&qpcTime);
    UNREFERENCED_PARAMETER(qpcTime);
    return (uint32_t)(ticks / 10000ULL);
}

FLT_PREOP_CALLBACK_STATUS SentinelPreCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
) {
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;
    uint32_t activeMode;
    uint32_t portConnected;
    uint64_t pathHash = 0u;
    SentinelMfVerdictAction action;
    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    if (InterlockedCompareExchange(&g_SentinelGlobals.Stopping, 0, 0) != 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (FlagOn(Data->Iopb->OperationFlags, SL_OPEN_PAGING_FILE) ||
        FlagOn(Data->Iopb->Parameters.Create.Options, FILE_DIRECTORY_FILE) ||
        FlagOn(Data->Iopb->Parameters.Create.Options, FILE_OPEN_REPARSE_POINT) ||
        FlagOn(Data->Iopb->Parameters.Create.Options, FILE_OPEN_BY_FILE_ID)) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }
    if (KeGetCurrentIrql() > PASSIVE_LEVEL) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
    activeMode = g_SentinelGlobals.Ring.metrics.active_mode;
    if (g_SentinelGlobals.SurfacePolicy.kill_switch_active != 0u ||
        (g_SentinelGlobals.SurfacePolicy.enabled_surfaces & SENTINEL_MF_SURFACE_FILEOPEN) == 0u) {
        activeMode = SENTINEL_MF_MODE_TELEMETRY_ONLY;
    }
    ExReleaseFastMutex(&g_SentinelGlobals.RingLock);

    if (activeMode == SENTINEL_MF_MODE_TELEMETRY_ONLY) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo
    );
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        return FLT_PREOP_SUCCESS_WITH_CALLBACK;
    }

    pathHash = sentinel_mf_hash_utf16_ci(
        (const uint16_t*)nameInfo->Name.Buffer,
        (uint16_t)(nameInfo->Name.Length / sizeof(WCHAR))
    );
    {
        uint32_t isProtectedPath = (uint32_t)sentinel_mf_is_protected_sentinel_path(
            (const uint16_t*)nameInfo->Name.Buffer,
            (uint16_t)(nameInfo->Name.Length / sizeof(WCHAR))
        );
        PEPROCESS requestor = FltGetRequestorProcess(Data);
        uint32_t callerPid = (requestor != NULL)
            ? (uint32_t)(ULONG_PTR)PsGetProcessId(requestor)
            : (uint32_t)(ULONG_PTR)PsGetCurrentProcessId();
        FltReleaseFileNameInformation(nameInfo);

        ExAcquireFastMutex(&g_SentinelGlobals.PortLock);
        portConnected = (g_SentinelGlobals.ClientPort != NULL) ? 1u : 0u;
        ExReleaseFastMutex(&g_SentinelGlobals.PortLock);

        ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
        action = sentinel_mf_evaluate_surface_decision(
            &g_SentinelGlobals.SurfacePolicy,
            &g_SentinelGlobals.Ring,
            &g_SentinelGlobals.VerdictCache,
            SENTINEL_MF_SURFACE_FILEOPEN,
            callerPid,
            g_SentinelGlobals.DefenderStats.protected_service_pid,
            0u,
            isProtectedPath,
            pathHash,
            0u,
            0u,
            0u,
            0u,
            0u,
            portConnected,
            0u,
            0u,
            SentinelGetTickMs32()
        );
        ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
    }

    if (action == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

FLT_POSTOP_CALLBACK_STATUS SentinelPostCreate(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
) {
    BOOLEAN isDir = FALSE;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    FILE_STANDARD_INFORMATION stdInfo;
    FILE_BASIC_INFORMATION basicInfo;
    NTSTATUS qStatus;
    uint32_t portConnected = 0u;
    UNREFERENCED_PARAMETER(CompletionContext);

    /*
     * FltIsDirectory, FltQueryInformationFile and FltGetFileNameInformation
     * are not safe from an elevated-IRQL or draining post-operation callback.
     */
    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) ||
        KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (!NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Status == STATUS_REPARSE) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (NT_SUCCESS(FltIsDirectory(FltObjects->FileObject, FltObjects->Instance, &isDir)) && isDir) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (FsRtlIsPagingFile(FltObjects->FileObject) ||
        FlagOn(Data->Iopb->OperationFlags, SL_OPEN_PAGING_FILE) ||
        FlagOn(Data->Iopb->Parameters.Create.Options, FILE_OPEN_REPARSE_POINT) ||
        FlagOn(Data->Iopb->Parameters.Create.Options, FILE_OPEN_BY_FILE_ID)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    RtlZeroMemory(&stdInfo, sizeof(stdInfo));
    RtlZeroMemory(&basicInfo, sizeof(basicInfo));
    qStatus = FltQueryInformationFile(
        FltObjects->Instance,
        FltObjects->FileObject,
        &stdInfo,
        sizeof(stdInfo),
        FileStandardInformation,
        NULL
    );
    if (NT_SUCCESS(qStatus) &&
        NT_SUCCESS(FltQueryInformationFile(
            FltObjects->Instance,
            FltObjects->FileObject,
            &basicInfo,
            sizeof(basicInfo),
            FileBasicInformation,
            NULL
        ))) {
        if (NT_SUCCESS(FltGetFileNameInformation(
                Data,
                FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                &nameInfo
            )) && nameInfo != NULL) {
            uint64_t pathHash = sentinel_mf_hash_utf16_ci(
                (const uint16_t*)nameInfo->Name.Buffer,
                (uint16_t)(nameInfo->Name.Length / sizeof(WCHAR))
            );
            uint32_t isProtectedPath = (uint32_t)sentinel_mf_is_protected_sentinel_path(
                (const uint16_t*)nameInfo->Name.Buffer,
                (uint16_t)(nameInfo->Name.Length / sizeof(WCHAR))
            );
            PEPROCESS requestor = FltGetRequestorProcess(Data);
            uint32_t callerPid = (requestor != NULL)
                ? (uint32_t)(ULONG_PTR)PsGetProcessId(requestor)
                : (uint32_t)(ULONG_PTR)PsGetCurrentProcessId();
            SentinelMfVerdictAction postAction;
            FltReleaseFileNameInformation(nameInfo);

            ExAcquireFastMutex(&g_SentinelGlobals.PortLock);
            portConnected = (g_SentinelGlobals.ClientPort != NULL) ? 1u : 0u;
            ExReleaseFastMutex(&g_SentinelGlobals.PortLock);

            ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
            postAction = sentinel_mf_evaluate_surface_decision(
                &g_SentinelGlobals.SurfacePolicy,
                &g_SentinelGlobals.Ring,
                &g_SentinelGlobals.VerdictCache,
                SENTINEL_MF_SURFACE_FILEOPEN,
                callerPid,
                g_SentinelGlobals.DefenderStats.protected_service_pid,
                0u,
                isProtectedPath,
                pathHash,
                1u,
                0u,
                (uint64_t)stdInfo.EndOfFile.QuadPart,
                (basicInfo.LastWriteTime.QuadPart > 116444736000000000LL)
                    ? (uint64_t)(basicInfo.LastWriteTime.QuadPart - 116444736000000000LL) * 100ULL
                    : 0u,
                0u,
                portConnected,
                0u,
                0u,
                SentinelGetTickMs32()
            );
            ExReleaseFastMutex(&g_SentinelGlobals.RingLock);

            if (postAction == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS) {
                FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
                Data->IoStatus.Status = STATUS_ACCESS_DENIED;
                Data->IoStatus.Information = 0;
                return FLT_POSTOP_FINISHED_PROCESSING;
            }
        }
    }

    {
        const LONGLONG filetime_unix_epoch_100ns = 116444736000000000LL;
        uint64_t sizeBytes = (uint64_t)stdInfo.EndOfFile.QuadPart;
        uint64_t mtimeNs = 0u;
        if (basicInfo.LastWriteTime.QuadPart > filetime_unix_epoch_100ns) {
            mtimeNs = (uint64_t)(basicInfo.LastWriteTime.QuadPart - filetime_unix_epoch_100ns) * 100ULL;
        }
        SentinelRecordMetadataEvent(
            Data,
            FltObjects,
            SENTINEL_MF_OP_CREATE,
            0u,
            sizeBytes,
            mtimeNs,
            0u
        );
    }
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static FLT_PREOP_CALLBACK_STATUS SentinelEvaluateProtectedFilePreOp(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_ BOOLEAN AllowPostCallback
) {
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;
    PEPROCESS requestor = NULL;
    uint32_t callerPid = 0u;
    uint32_t protectedPid = 0u;
    int isProtected = 0;
    SentinelMfVerdictAction action = SENTINEL_MF_ACTION_ALLOW;

    if (InterlockedCompareExchange(&g_SentinelGlobals.Stopping, 0, 0) != 0 ||
        Data->RequestorMode == KernelMode ||
        KeGetCurrentIrql() > APC_LEVEL ||
        FltObjects == NULL ||
        FltObjects->FileObject == NULL ||
        FsRtlIsPagingFile(FltObjects->FileObject)) {
        return AllowPostCallback ? FLT_PREOP_SUCCESS_WITH_CALLBACK : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    status = FltGetFileNameInformation(
        Data,
        FLT_FILE_NAME_OPENED | FLT_FILE_NAME_QUERY_DEFAULT,
        &nameInfo
    );
    if (!NT_SUCCESS(status) || nameInfo == NULL) {
        return AllowPostCallback ? FLT_PREOP_SUCCESS_WITH_CALLBACK : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    isProtected = sentinel_mf_is_protected_sentinel_path(
        (const uint16_t*)nameInfo->Name.Buffer,
        (uint16_t)(nameInfo->Name.Length / sizeof(WCHAR))
    );
    FltReleaseFileNameInformation(nameInfo);
    if (!isProtected) {
        return AllowPostCallback ? FLT_PREOP_SUCCESS_WITH_CALLBACK : FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    requestor = FltGetRequestorProcess(Data);
    callerPid = (requestor != NULL)
        ? (uint32_t)(ULONG_PTR)PsGetProcessId(requestor)
        : (uint32_t)(ULONG_PTR)PsGetCurrentProcessId();

    ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
    protectedPid = g_SentinelGlobals.DefenderStats.protected_service_pid;
    if (g_SentinelGlobals.SurfacePolicy.kill_switch_active != 0u ||
        (g_SentinelGlobals.SurfacePolicy.enabled_surfaces & SENTINEL_MF_SURFACE_TAMPER_WRITE) == 0u) {
        action = SENTINEL_MF_ACTION_ALLOW;
    } else {
        uint32_t isSelf = (callerPid <= 4u || (protectedPid != 0u && callerPid == protectedPid)) ? 1u : 0u;
        action = sentinel_mf_evaluate_tamper_write(&g_SentinelGlobals.Ring, 1u, isSelf);
    }
    ExReleaseFastMutex(&g_SentinelGlobals.RingLock);

    if (action == SENTINEL_MF_ACTION_DENY_KNOWN_MALICIOUS) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return AllowPostCallback ? FLT_PREOP_SUCCESS_WITH_CALLBACK : FLT_PREOP_SUCCESS_NO_CALLBACK;
}

FLT_PREOP_CALLBACK_STATUS SentinelPreWrite(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
) {
    *CompletionContext = NULL;
    return SentinelEvaluateProtectedFilePreOp(Data, FltObjects, TRUE);
}

FLT_PREOP_CALLBACK_STATUS SentinelPreSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _Flt_CompletionContext_Outptr_ PVOID* CompletionContext
) {
    FILE_INFORMATION_CLASS infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    *CompletionContext = NULL;
    if (infoClass == FileRenameInformation ||
        infoClass == FileRenameInformationEx ||
        infoClass == FileDispositionInformation ||
        infoClass == FileDispositionInformationEx) {
        return SentinelEvaluateProtectedFilePreOp(Data, FltObjects, TRUE);
    }
    return FLT_PREOP_SUCCESS_WITH_CALLBACK;
}

FLT_POSTOP_CALLBACK_STATUS SentinelPostSetInformation(
    _Inout_ PFLT_CALLBACK_DATA Data,
    _In_ PCFLT_RELATED_OBJECTS FltObjects,
    _In_opt_ PVOID CompletionContext,
    _In_ FLT_POST_OPERATION_FLAGS Flags
) {
    FILE_INFORMATION_CLASS infoClass;
    UNREFERENCED_PARAMETER(CompletionContext);

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) ||
        KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (!NT_SUCCESS(Data->IoStatus.Status)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    if (infoClass == FileRenameInformation || infoClass == FileRenameInformationEx) {
        SentinelRecordMetadataEvent(Data, FltObjects, SENTINEL_MF_OP_RENAME, 0x04u, 0u, 0u, 0u);
    } else if (infoClass == FileDispositionInformation || infoClass == FileDispositionInformationEx) {
        SentinelRecordMetadataEvent(Data, FltObjects, SENTINEL_MF_OP_DELETE, 0u, 0u, 0u, 0u);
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

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING) ||
        KeGetCurrentIrql() > APC_LEVEL) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    if (FltObjects != NULL && FltObjects->FileObject != NULL &&
        FlagOn(FltObjects->FileObject->Flags, FO_FILE_MODIFIED)) {
        SentinelRecordMetadataEvent(Data, FltObjects, SENTINEL_MF_OP_CLEANUP_MODIFIED, 0x02u, 0u, 0u, 0u);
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

    if (VolumeDeviceType == FILE_DEVICE_CD_ROM ||
        VolumeDeviceType == FILE_DEVICE_CD_ROM_FILE_SYSTEM) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }

    if (VolumeFilesystemType == FLT_FSTYPE_RAW ||
        VolumeFilesystemType == FLT_FSTYPE_MUP ||
        VolumeFilesystemType == FLT_FSTYPE_NPFS ||
        VolumeFilesystemType == FLT_FSTYPE_MSFS) {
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
    NTSTATUS status = STATUS_SUCCESS;
    UNREFERENCED_PARAMETER(ServerPortCookie);
    *ConnectionPortCookie = NULL;

    if (ConnectionContext == NULL ||
        SizeOfContext != sizeof(SentinelMfConnectContext)) {
        return STATUS_ACCESS_DENIED;
    }

    {
        const SentinelMfConnectContext* ctx = (const SentinelMfConnectContext*)ConnectionContext;
        if (ctx->magic != SENTINEL_MF_CONNECT_MAGIC ||
            ctx->protocol_version != SENTINEL_MF_PROTO_VERSION) {
            return STATUS_ACCESS_DENIED;
        }
    }

    ExAcquireFastMutex(&g_SentinelGlobals.PortLock);
    if (InterlockedCompareExchange(&g_SentinelGlobals.Stopping, 0, 0) != 0) {
        status = STATUS_TOO_LATE;
    } else if (g_SentinelGlobals.ClientPort != NULL) {
        status = STATUS_CONNECTION_ACTIVE;
    } else {
        g_SentinelGlobals.ClientPort = ClientPort;
    }
    ExReleaseFastMutex(&g_SentinelGlobals.PortLock);

    if (NT_SUCCESS(status)) {
        KeSetEvent(&g_SentinelGlobals.WakeEvent, IO_NO_INCREMENT, FALSE);
    }
    return status;
}

VOID SentinelPortDisconnect(_In_opt_ PVOID ConnectionCookie) {
    PFLT_PORT portToClose = NULL;
    PFLT_FILTER filterRef = NULL;
    LARGE_INTEGER waitSlice;
    UNREFERENCED_PARAMETER(ConnectionCookie);

    ExAcquireFastMutex(&g_SentinelGlobals.PortLock);
    portToClose = g_SentinelGlobals.ClientPort;
    filterRef = g_SentinelGlobals.Filter;
    g_SentinelGlobals.ClientPort = NULL;
    ExReleaseFastMutex(&g_SentinelGlobals.PortLock);

    ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
    g_SentinelGlobals.DefenderStats.protected_service_pid = 0u;
    ExReleaseFastMutex(&g_SentinelGlobals.RingLock);

    waitSlice.QuadPart = -10000LL; /* 1ms */
    while (InterlockedCompareExchange(&g_SentinelGlobals.ActiveSends, 0, 0) > 0) {
        KeDelayExecutionThread(KernelMode, FALSE, &waitSlice);
    }

    if (portToClose != NULL && filterRef != NULL) {
        FltCloseClientPort(filterRef, &portToClose);
    }
}

NTSTATUS SentinelPortMessageNotify(
    _In_opt_ PVOID PortCookie,
    _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
    _In_ ULONG InputBufferLength,
    _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
    _In_ ULONG OutputBufferLength,
    _Out_ PULONG ReturnOutputBufferLength
) {
    int applied = 0;
    UNREFERENCED_PARAMETER(PortCookie);

    if (ReturnOutputBufferLength != NULL) {
        *ReturnOutputBufferLength = 0;
    }
    if (InputBuffer == NULL) {
        return STATUS_INVALID_PARAMETER;
    }

    if (InputBufferLength == sizeof(SentinelMfPolicyConfigUpdate)) {
        SentinelMfPolicyConfigUpdate cfg;
        RtlCopyMemory(&cfg, InputBuffer, sizeof(cfg));
        ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
        applied = sentinel_mf_apply_policy_config(
            &g_SentinelGlobals.Ring,
            &g_SentinelGlobals.VerdictCache,
            &cfg
        );
        ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
        return applied ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    }

    if (InputBufferLength == sizeof(SentinelMfVerdictUpdate)) {
        SentinelMfVerdictUpdate upd;
        RtlCopyMemory(&upd, InputBuffer, sizeof(upd));
        ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
        applied = sentinel_mf_verdict_cache_upsert(&g_SentinelGlobals.VerdictCache, &upd);
        ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
        return applied ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    }

    if (InputBufferLength == sizeof(SentinelMfProtectedPidUpdate)) {
        SentinelMfProtectedPidUpdate pidUpd;
        RtlCopyMemory(&pidUpd, InputBuffer, sizeof(pidUpd));
        if (pidUpd.magic == SENTINEL_MF_PROTECTED_PID_MAGIC &&
            pidUpd.protocol_version == SENTINEL_MF_PROTO_VERSION) {
            ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
            g_SentinelGlobals.DefenderStats.protected_service_pid = pidUpd.protected_service_pid;
            ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
            return STATUS_SUCCESS;
        }
    }

    if (InputBufferLength == sizeof(SentinelMfStatusQuery)) {
        SentinelMfStatusQuery qry;
        RtlCopyMemory(&qry, InputBuffer, sizeof(qry));
        if (qry.magic == SENTINEL_MF_EMERGENCY_AUDIT_MAGIC &&
            qry.protocol_version == SENTINEL_MF_PROTO_VERSION) {
            ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
            sentinel_mf_emergency_revert_audit(&g_SentinelGlobals.Ring, &g_SentinelGlobals.VerdictCache);
            ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
            return STATUS_SUCCESS;
        }
        if (qry.magic == SENTINEL_MF_STATUS_QUERY_MAGIC &&
            qry.protocol_version == SENTINEL_MF_PROTO_VERSION) {
            SentinelMfStatusSnapshot snap;
            if (OutputBuffer == NULL || OutputBufferLength < sizeof(snap)) {
                return STATUS_BUFFER_TOO_SMALL;
            }
            RtlZeroMemory(&snap, sizeof(snap));
            ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
            snap.protocol_version = SENTINEL_MF_PROTO_VERSION;
            snap.active_policy_version = g_SentinelGlobals.VerdictCache.active_policy_version;
            snap.active_mode = g_SentinelGlobals.Ring.metrics.active_mode;
            snap.decision_deadline_ms = g_SentinelGlobals.Ring.metrics.decision_deadline_ms;
            snap.cb_process = g_SentinelGlobals.ProcessNotifyRegistered ? 1u : 0u;
            snap.cb_image = g_SentinelGlobals.ImageNotifyRegistered ? 1u : 0u;
            snap.cb_ob = (g_SentinelGlobals.ObRegistrationHandle != NULL) ? 1u : 0u;
            snap.cb_cm = g_SentinelGlobals.CmRegistered ? 1u : 0u;
            snap.ring_count = g_SentinelGlobals.Ring.count;
            snap.protected_service_pid = g_SentinelGlobals.DefenderStats.protected_service_pid;
            snap.enqueued = g_SentinelGlobals.Ring.metrics.enqueued;
            snap.overflow_drops = g_SentinelGlobals.Ring.metrics.overflow_drops;
            snap.port_send_failures = g_SentinelGlobals.Ring.metrics.port_send_failures;
            snap.timeout_fallbacks = g_SentinelGlobals.Ring.metrics.timeout_fallbacks;
            snap.pre_create_checks = g_SentinelGlobals.VerdictCache.pre_create_checks;
            snap.pre_create_denies = g_SentinelGlobals.VerdictCache.pre_create_denies;
            snap.cm_registry_blocks = g_SentinelGlobals.DefenderStats.cm_registry_blocks;
            snap.ob_stripped_attempts = g_SentinelGlobals.DefenderStats.ob_stripped_attempts;
            ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
            RtlCopyMemory(OutputBuffer, &snap, sizeof(snap));
            if (ReturnOutputBufferLength != NULL) {
                *ReturnOutputBufferLength = sizeof(snap);
            }
            return STATUS_SUCCESS;
        }
    }

    if (InputBufferLength == sizeof(SentinelMfSurfacePolicyUpdate)) {
        SentinelMfSurfacePolicyUpdate surfCmd;
        RtlCopyMemory(&surfCmd, InputBuffer, sizeof(surfCmd));
        if (surfCmd.magic == SENTINEL_MF_SURFACE_CFG_MAGIC) {
            ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
            applied = sentinel_mf_apply_surface_command(
                &g_SentinelGlobals.SurfacePolicy,
                &g_SentinelGlobals.Ring,
                &g_SentinelGlobals.VerdictCache,
                &surfCmd
            );
            ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
            return applied ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
        }
    }

    if (InputBufferLength == sizeof(SentinelMfSurfacePolicyQuery)) {
        SentinelMfSurfacePolicyQuery surfQry;
        RtlCopyMemory(&surfQry, InputBuffer, sizeof(surfQry));
        if (surfQry.magic == SENTINEL_MF_SURFACE_QUERY_MAGIC &&
            surfQry.protocol_version == SENTINEL_MF_PROTO_VERSION &&
            surfQry.reserved == 0u) {
            SentinelMfSurfaceStatusSnapshot surfSnap;
            if (OutputBuffer == NULL || OutputBufferLength < sizeof(surfSnap)) {
                return STATUS_BUFFER_TOO_SMALL;
            }
            RtlZeroMemory(&surfSnap, sizeof(surfSnap));
            ExAcquireFastMutex(&g_SentinelGlobals.RingLock);
            sentinel_mf_fill_surface_status(
                &g_SentinelGlobals.SurfacePolicy,
                &g_SentinelGlobals.Ring,
                &surfSnap
            );
            ExReleaseFastMutex(&g_SentinelGlobals.RingLock);
            RtlCopyMemory(OutputBuffer, &surfSnap, sizeof(surfSnap));
            if (ReturnOutputBufferLength != NULL) {
                *ReturnOutputBufferLength = sizeof(surfSnap);
            }
            return STATUS_SUCCESS;
        }
    }

    return STATUS_INVALID_PARAMETER;
}

NTSTATUS SentinelUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags) {
    PFLT_PORT serverPort = NULL;
    UNREFERENCED_PARAMETER(Flags);

    InterlockedExchange(&g_SentinelGlobals.Stopping, 1);

    ExAcquireFastMutex(&g_SentinelGlobals.PortLock);
    serverPort = g_SentinelGlobals.ServerPort;
    g_SentinelGlobals.ServerPort = NULL;
    ExReleaseFastMutex(&g_SentinelGlobals.PortLock);

    if (serverPort != NULL) {
        FltCloseCommunicationPort(serverPort);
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

    if (g_SentinelGlobals.ProcessNotifyRegistered) {
        PsSetCreateProcessNotifyRoutineEx(SentinelProcessCreateNotify, TRUE);
        g_SentinelGlobals.ProcessNotifyRegistered = FALSE;
    }
    if (g_SentinelGlobals.ImageNotifyRegistered) {
        PsRemoveLoadImageNotifyRoutine(SentinelLoadImageNotify);
        g_SentinelGlobals.ImageNotifyRegistered = FALSE;
    }
    if (g_SentinelGlobals.ObRegistrationHandle != NULL) {
        ObUnRegisterCallbacks(g_SentinelGlobals.ObRegistrationHandle);
        g_SentinelGlobals.ObRegistrationHandle = NULL;
    }
    if (g_SentinelGlobals.CmRegistered) {
        CmUnRegisterCallback(g_SentinelGlobals.CmCookie);
        g_SentinelGlobals.CmRegistered = FALSE;
    }

    if (g_SentinelGlobals.Filter != NULL) {
        FltUnregisterFilter(g_SentinelGlobals.Filter);
        g_SentinelGlobals.Filter = NULL;
    }
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION g_Callbacks[] = {
    { IRP_MJ_CREATE, 0, SentinelPreCreate, SentinelPostCreate },
    { IRP_MJ_WRITE, 0, SentinelPreWrite, SentinelPostWrite },
    { IRP_MJ_SET_INFORMATION, 0, SentinelPreSetInformation, SentinelPostSetInformation },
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
    ExInitializeFastMutex(&g_SentinelGlobals.PortLock);
    ExInitializeFastMutex(&g_SentinelGlobals.RingLock);
    KeInitializeEvent(&g_SentinelGlobals.WakeEvent, SynchronizationEvent, FALSE);
    KeInitializeEvent(&g_SentinelGlobals.StopEvent, NotificationEvent, FALSE);
    sentinel_mf_ring_init(&g_SentinelGlobals.Ring);
    sentinel_mf_verdict_cache_init(&g_SentinelGlobals.VerdictCache);
    sentinel_mf_surface_policy_init(&g_SentinelGlobals.SurfacePolicy);
    sentinel_mf_defender_stats_init(&g_SentinelGlobals.DefenderStats);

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
            SentinelPortMessageNotify,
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
    if (!NT_SUCCESS(status)) {
        /*
         * The system thread is already running. If obtaining an object
         * reference fails, stop and join it through the still-open kernel
         * handle before allowing unload to continue.
         */
        KeSetEvent(&g_SentinelGlobals.StopEvent, IO_NO_INCREMENT, FALSE);
        (VOID)ZwWaitForSingleObject(threadHandle, FALSE, NULL);
        ZwClose(threadHandle);
        SentinelUnload(0);
        return status;
    }
    ZwClose(threadHandle);

    status = PsSetCreateProcessNotifyRoutineEx(SentinelProcessCreateNotify, FALSE);
    if (NT_SUCCESS(status)) {
        g_SentinelGlobals.ProcessNotifyRegistered = TRUE;
    } else {
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_ERROR_LEVEL,
            "Sentinel: process notification registration failed (0x%08lX).\n",
            (ULONG)status
        );
    }

    status = PsSetLoadImageNotifyRoutine(SentinelLoadImageNotify);
    if (NT_SUCCESS(status)) {
        g_SentinelGlobals.ImageNotifyRegistered = TRUE;
    } else {
        DbgPrintEx(
            DPFLTR_IHVDRIVER_ID,
            DPFLTR_ERROR_LEVEL,
            "Sentinel: image notification registration failed (0x%08lX).\n",
            (ULONG)status
        );
    }

    {
        OB_OPERATION_REGISTRATION obOps[1];
        OB_CALLBACK_REGISTRATION obReg;
        UNICODE_STRING obAlt;
        RtlZeroMemory(obOps, sizeof(obOps));
        RtlZeroMemory(&obReg, sizeof(obReg));
        RtlInitUnicodeString(&obAlt, L"328511");
        obOps[0].ObjectType = PsProcessType;
        obOps[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
        obOps[0].PreOperation = SentinelObPreProcessCallback;
        obReg.Version = OB_FLT_REGISTRATION_VERSION;
        obReg.OperationRegistrationCount = 1;
        obReg.Altitude = obAlt;
        obReg.OperationRegistration = obOps;
        status = ObRegisterCallbacks(&obReg, &g_SentinelGlobals.ObRegistrationHandle);
        if (!NT_SUCCESS(status)) {
            g_SentinelGlobals.ObRegistrationHandle = NULL;
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_ERROR_LEVEL,
                "Sentinel: ObRegisterCallbacks failed (0x%08lX); process-handle protection is unavailable.\n",
                (ULONG)status
            );
        }
    }
    {
        UNICODE_STRING cmAlt;
        RtlInitUnicodeString(&cmAlt, L"328512");
        status = CmRegisterCallbackEx(
            SentinelRegistryCallback,
            &cmAlt,
            DriverObject,
            NULL,
            &g_SentinelGlobals.CmCookie,
            NULL
        );
        if (NT_SUCCESS(status)) {
            g_SentinelGlobals.CmRegistered = TRUE;
        } else {
            DbgPrintEx(
                DPFLTR_IHVDRIVER_ID,
                DPFLTR_ERROR_LEVEL,
                "Sentinel: registry callback registration failed (0x%08lX); registry protection is unavailable.\n",
                (ULONG)status
            );
        }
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
