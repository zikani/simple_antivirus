#include "sentinel_service.h"

#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sddl.h>
#include <stdio.h>

/*
 * Restricted SDDL DACL:
 *   D:P(A;;GA;;;SY)(A;;GA;;;BA)
 * Grants GENERIC_ALL strictly to LocalSystem (SY) and Built-in Administrators (BA).
 */
static const wchar_t* SENTINEL_PIPE_SDDL = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";

static SERVICE_STATUS_HANDLE g_status_handle = NULL;
static SERVICE_STATUS g_service_status;
static HANDLE g_stop_event = NULL;
static SentinelServiceContext g_service_ctx;

static void report_service_status(DWORD state, DWORD exit_code, DWORD wait_hint) {
    static DWORD checkpoint = 1;
    g_service_status.dwCurrentState = state;
    g_service_status.dwWin32ExitCode = exit_code;
    g_service_status.dwWaitHint = wait_hint;
    g_service_status.dwControlsAccepted = (state == SERVICE_START_PENDING) ? 0 : SERVICE_ACCEPT_STOP;
    g_service_status.dwCheckPoint =
        (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkpoint++;
    if (g_status_handle != NULL) {
        SetServiceStatus(g_status_handle, &g_service_status);
    }
}

static DWORD WINAPI service_ctrl_handler(
    DWORD control,
    DWORD event_type,
    LPVOID event_data,
    LPVOID context
) {
    (void)event_type;
    (void)event_data;
    (void)context;
    if (control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN) {
        report_service_status(SERVICE_STOP_PENDING, NO_ERROR, 3000);
        if (g_stop_event != NULL) {
            SetEvent(g_stop_event);
        }
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static HANDLE create_restricted_named_pipe(void) {
    SECURITY_ATTRIBUTES sa;
    PSECURITY_DESCRIPTOR sd = NULL;
    HANDLE pipe = INVALID_HANDLE_VALUE;

    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = FALSE;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            SENTINEL_PIPE_SDDL,
            SDDL_REVISION_1,
            &sd,
            NULL
        )) {
        return INVALID_HANDLE_VALUE;
    }
    sa.lpSecurityDescriptor = sd;

    pipe = CreateNamedPipeA(
        SENTINEL_IPC_PIPE_NAME,
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
        PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        4,
        (DWORD)sizeof(SentinelIpcMessage),
        (DWORD)sizeof(SentinelIpcMessage),
        1000,
        &sa
    );

    LocalFree(sd);
    return pipe;
}

static void WINAPI service_main(DWORD argc, LPTSTR* argv) {
    HANDLE pipe = INVALID_HANDLE_VALUE;
    (void)argc;
    (void)argv;

    memset(&g_service_status, 0, sizeof(g_service_status));
    g_service_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status_handle = RegisterServiceCtrlHandlerExA("SentinelService", service_ctrl_handler, NULL);
    if (g_status_handle == NULL) {
        return;
    }

    report_service_status(SERVICE_START_PENDING, NO_ERROR, 3000);
    sentinel_svc_init(&g_service_ctx);
    sentinel_svc_start(&g_service_ctx);

    g_stop_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (g_stop_event == NULL) {
        sentinel_svc_stop(&g_service_ctx);
        report_service_status(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }

    pipe = create_restricted_named_pipe();
    report_service_status(SERVICE_RUNNING, NO_ERROR, 0);

    while (WaitForSingleObject(g_stop_event, 250) == WAIT_TIMEOUT) {
        /* Poll/accept bounded IPC frames and FltMgr port events when driver is attached. */
        if (pipe != INVALID_HANDLE_VALUE) {
            SentinelIpcMessage incoming;
            DWORD bytes_read = 0;
            if (PeekNamedPipe(pipe, NULL, 0, NULL, &bytes_read, NULL) && bytes_read > 0) {
                if (ReadFile(pipe, &incoming, sizeof(incoming), &bytes_read, NULL)) {
                    sentinel_svc_submit_message(&g_service_ctx, &incoming, 1u);
                } else {
                    sentinel_svc_record_disconnect(&g_service_ctx);
                    DisconnectNamedPipe(pipe);
                }
            }
        }
    }

    if (pipe != INVALID_HANDLE_VALUE) {
        CloseHandle(pipe);
    }
    CloseHandle(g_stop_event);
    sentinel_svc_stop(&g_service_ctx);
    report_service_status(SERVICE_STOPPED, NO_ERROR, 0);
}

int main(void) {
    SERVICE_TABLE_ENTRYA table[] = {
        {"SentinelService", (LPSERVICE_MAIN_FUNCTIONA)service_main},
        {NULL, NULL}
    };
    if (!StartServiceCtrlDispatcherA(table)) {
        /* Allow non-SCM console smoke check in developer environments. */
        SentinelServiceContext local_ctx;
        SentinelServiceHealth health;
        sentinel_svc_init(&local_ctx);
        sentinel_svc_start(&local_ctx);
        sentinel_svc_emit_mock_event(&local_ctx, "C:\\Windows\\Temp\\eicar.txt", 0x02u, 68u, 1000000u);
        health = sentinel_svc_get_health(&local_ctx);
        printf("SentinelService console smoke mode: queue=%u events=%llu\n",
               health.queue_depth, (unsigned long long)health.events_received);
        sentinel_svc_stop(&local_ctx);
    }
    return 0;
}

#else

#include <stdio.h>

int main(void) {
    SentinelServiceContext ctx;
    SentinelServiceHealth health;
    sentinel_svc_init(&ctx);
    sentinel_svc_start(&ctx);
    sentinel_svc_emit_mock_event(&ctx, "/tmp/sentinel_smoke.txt", SENTINEL_FLAG_MODIFIED, 68u, 1000000u);
    health = sentinel_svc_get_health(&ctx);
    printf("SentinelService portable core check: queue=%u events=%llu\n",
           health.queue_depth, (unsigned long long)health.events_received);
    sentinel_svc_stop(&ctx);
    return 0;
}

#endif
