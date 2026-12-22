#ifdef _WIN32

#define WIN32_LEAN_AND_MEAN
#include "sentinel_service.h"
#include "wfp_ioctl_client.h"

#include <windows.h>
#include <fltuser.h>
#include <sddl.h>
#include "minifilter_protocol.h"
#include <stdio.h>
#include <string.h>

/*
 * Restricted SDDL DACL:
 *   D:P(A;;GA;;;SY)(A;;GA;;;BA)
 * Grants GENERIC_ALL strictly to LocalSystem (SY) and Built-in Administrators (BA).
 */
static const wchar_t* SENTINEL_PIPE_SDDL = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";

#define SENTINEL_PIPE_IO_TIMEOUT_MS 5000u
#define SENTINEL_KERNEL_CFG_MAGIC   0x5043544Eu /* 'NTCP' */

typedef struct SentinelKernelPortMessage {
    FILTER_MESSAGE_HEADER hdr;
    SentinelDriverRecordWire record;
    OVERLAPPED ov;
} SentinelKernelPortMessage;

typedef struct SentinelKernelPolicyConfig {
    uint32_t magic;
    uint32_t protocol_version;
    uint32_t policy_version;
    uint32_t active_mode;
    uint32_t decision_deadline_ms;
    uint32_t enforce_known_malicious_only;
} SentinelKernelPolicyConfig;

static SERVICE_STATUS_HANDLE g_status_handle = NULL;
static SERVICE_STATUS g_service_status;
static HANDLE g_stop_event = NULL;
static CRITICAL_SECTION g_ctx_lock;
static SentinelServiceContext g_service_ctx;
static SentinelWfpClient g_wfp_client;

static void try_init_wfp_audit_policy(void) {
    SentinelWfpPolicyConfig cfg;
    sentinel_wfp_client_init(&g_wfp_client);
    if (sentinel_wfp_client_open(&g_wfp_client) == SENTINEL_WFP_CLIENT_OK) {
        if (sentinel_wfp_build_policy_cfg(
                &cfg,
                1u,
                (uint32_t)SENTINEL_WFP_MODE_AUDIT,
                150u) == SENTINEL_WFP_CLIENT_OK) {
            (void)sentinel_wfp_client_set_policy(&g_wfp_client, &cfg);
        }
    }
}

static void shutdown_wfp_client(void) {
    if (g_wfp_client.connected) {
        (void)sentinel_wfp_client_emergency_audit(&g_wfp_client);
    }
    sentinel_wfp_client_close(&g_wfp_client);
}

static void report_service_status(DWORD state, DWORD exit_code, DWORD wait_hint) {
    static DWORD checkpoint = 1;
    g_service_status.dwCurrentState = state;
    g_service_status.dwWin32ExitCode = exit_code;
    g_service_status.dwWaitHint = wait_hint;
    g_service_status.dwControlsAccepted =
        (state == SERVICE_START_PENDING)
            ? 0
            : (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN);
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
    if (control == SERVICE_CONTROL_STOP ||
        control == SERVICE_CONTROL_SHUTDOWN ||
        control == SERVICE_CONTROL_PRESHUTDOWN) {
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
        SENTINEL_MAX_PIPE_INSTANCES,
        (DWORD)sizeof(SentinelIpcMessage),
        (DWORD)sizeof(SentinelIpcMessage),
        1000,
        &sa
    );

    LocalFree(sd);
    return pipe;
}

static uint32_t authenticate_named_pipe_client(HANDLE pipe) {
    HANDLE token = NULL;
    PSID admin_sid = NULL;
    PSID system_sid = NULL;
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    SECURITY_IMPERSONATION_LEVEL imp_level = SecurityAnonymous;
    DWORD imp_len = 0;
    BOOL is_admin = FALSE;
    BOOL is_system = FALSE;
    ULONG client_pid = 0;
    uint32_t authorized = 0u;

    if (!GetNamedPipeClientProcessId(pipe, &client_pid) || client_pid == 0) {
        return 0u;
    }
    if (!ImpersonateNamedPipeClient(pipe)) {
        return 0u;
    }
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        RevertToSelf();
        return 0u;
    }

    if (!GetTokenInformation(
            token,
            TokenImpersonationLevel,
            &imp_level,
            (DWORD)sizeof(imp_level),
            &imp_len
        ) || imp_level < SecurityIdentification) {
        CloseHandle(token);
        RevertToSelf();
        return 0u;
    }

    if (AllocateAndInitializeSid(
            &nt_auth,
            2,
            SECURITY_BUILTIN_DOMAIN_RID,
            DOMAIN_ALIAS_RID_ADMINS,
            0, 0, 0, 0, 0, 0,
            &admin_sid
        )) {
        (void)CheckTokenMembership(token, admin_sid, &is_admin);
        FreeSid(admin_sid);
    }

    if (AllocateAndInitializeSid(
            &nt_auth,
            1,
            SECURITY_LOCAL_SYSTEM_RID,
            0, 0, 0, 0, 0, 0, 0,
            &system_sid
        )) {
        (void)CheckTokenMembership(token, system_sid, &is_system);
        FreeSid(system_sid);
    }

    authorized = (is_admin || is_system) ? 1u : 0u;
    CloseHandle(token);
    RevertToSelf();
    return authorized;
}

static void push_policy_config_to_driver(
    HANDLE port,
    const SentinelPolicySnapshot* snap,
    uint32_t* last_pushed_version
) {
    SentinelKernelPolicyConfig cfg;
    DWORD bytes_out = 0;
    HRESULT hr;

    if (port == INVALID_HANDLE_VALUE || snap == NULL || last_pushed_version == NULL) {
        return;
    }
    if (snap->policy_version == *last_pushed_version) {
        return;
    }

    memset(&cfg, 0, sizeof(cfg));
    cfg.magic = SENTINEL_KERNEL_CFG_MAGIC;
    cfg.protocol_version = snap->protocol_version;
    cfg.policy_version = snap->policy_version;
    cfg.active_mode = snap->mode;
    cfg.decision_deadline_ms = snap->decision_deadline_ms;
    cfg.enforce_known_malicious_only = snap->enforce_known_malicious_only;

    hr = FilterSendMessage(port, &cfg, (DWORD)sizeof(cfg), NULL, 0, &bytes_out);
    if (SUCCEEDED(hr)) {
        *last_pushed_version = snap->policy_version;
    }
}

static void push_pending_kernel_verdicts(
    HANDLE port,
    const SentinelPolicySnapshot* snap
) {
    SentinelKernelVerdictUpdate pending[64];
    uint32_t count;
    uint32_t i;
    DWORD bytes_out = 0;
    ULONGLONG now_ms;

    if (port == INVALID_HANDLE_VALUE || snap == NULL) {
        return;
    }
    EnterCriticalSection(&g_ctx_lock);
    count = sentinel_svc_take_kernel_verdicts(&g_service_ctx, pending, 64u);
    LeaveCriticalSection(&g_ctx_lock);
    if (count == 0u) {
        return;
    }
    now_ms = GetTickCount64();
    for (i = 0u; i < count; ++i) {
        SentinelMfVerdictUpdate out;
        memset(&out, 0, sizeof(out));
        out.magic = SENTINEL_MF_VERDICT_MAGIC;
        out.path_hash = pending[i].path_hash;
        out.decision.protocol_version = snap->protocol_version;
        out.decision.policy_version = snap->policy_version;
        out.decision.volume_serial = pending[i].volume_serial;
        out.decision.file_size_bytes = pending[i].file_size_bytes;
        out.decision.mtime_ns = pending[i].mtime_ns;
        out.decision.action = pending[i].action;
        out.decision.expires_at_tick_ms =
            (uint32_t)((now_ms + ((ULONGLONG)snap->cache_ttl_seconds * 1000ULL)) & 0xFFFFFFFFULL);
        (void)FilterSendMessage(port, &out, (DWORD)sizeof(out), NULL, 0, &bytes_out);
    }
}

static void push_pending_surface_commands(HANDLE port) {
    SentinelSurfacePolicyCommand pending[16];
    uint32_t count;
    uint32_t i;
    DWORD bytes_out = 0;

    if (port == INVALID_HANDLE_VALUE) {
        return;
    }
    EnterCriticalSection(&g_ctx_lock);
    count = sentinel_svc_take_surface_commands(&g_service_ctx, pending, 16u);
    LeaveCriticalSection(&g_ctx_lock);
    for (i = 0u; i < count; ++i) {
        (void)FilterSendMessage(port, &pending[i], (DWORD)sizeof(pending[i]), NULL, 0, &bytes_out);
    }
}

static DWORD WINAPI filter_port_worker(LPVOID unused) {
    HANDLE port = INVALID_HANDLE_VALUE;
    HANDLE msg_event = NULL;
    SentinelKernelPortMessage kmsg;
    SentinelFilterConnectContext conn_ctx;
    (void)unused;

    msg_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (msg_event == NULL) {
        return 1;
    }

    conn_ctx.magic = SENTINEL_FILTER_CONNECT_MAGIC;
    conn_ctx.protocol_version = SENTINEL_PROTO_VERSION;

    while (WaitForSingleObject(g_stop_event, 0) == WAIT_TIMEOUT) {
        uint32_t last_pushed_version = 0u;
        SentinelPolicySnapshot initial_policy;
        HRESULT hr = FilterConnectCommunicationPort(
            SENTINEL_FILTER_PORT_NAME,
            0,
            &conn_ctx,
            (WORD)sizeof(conn_ctx),
            NULL,
            &port
        );
        if (FAILED(hr) || port == INVALID_HANDLE_VALUE) {
            EnterCriticalSection(&g_ctx_lock);
            sentinel_svc_set_driver_connected(&g_service_ctx, 0u);
            LeaveCriticalSection(&g_ctx_lock);
            if (WaitForSingleObject(g_stop_event, 500) != WAIT_TIMEOUT) {
                break;
            }
            continue;
        }

        EnterCriticalSection(&g_ctx_lock);
        sentinel_svc_set_driver_connected(&g_service_ctx, 1u);
        initial_policy = g_service_ctx.active_policy;
        LeaveCriticalSection(&g_ctx_lock);
        push_policy_config_to_driver(port, &initial_policy, &last_pushed_version);

        while (WaitForSingleObject(g_stop_event, 0) == WAIT_TIMEOUT) {
            OVERLAPPED ov;
            DWORD bytes_returned = 0;
            HANDLE handles[2];
            DWORD wait_res;
            SentinelPolicySnapshot current_policy;
            const DWORD expected_size =
                (DWORD)(sizeof(FILTER_MESSAGE_HEADER) + sizeof(SentinelDriverRecordWire));

            EnterCriticalSection(&g_ctx_lock);
            current_policy = g_service_ctx.active_policy;
            LeaveCriticalSection(&g_ctx_lock);
            push_policy_config_to_driver(port, &current_policy, &last_pushed_version);
            push_pending_kernel_verdicts(port, &current_policy);
            push_pending_surface_commands(port);

            memset(&kmsg, 0, sizeof(kmsg));
            memset(&ov, 0, sizeof(ov));
            ResetEvent(msg_event);
            ov.hEvent = msg_event;

            hr = FilterGetMessage(
                port,
                &kmsg.hdr,
                expected_size,
                &ov
            );
            if (hr == HRESULT_FROM_WIN32(ERROR_IO_PENDING)) {
                handles[0] = g_stop_event;
                handles[1] = msg_event;
                wait_res = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
                if (wait_res == WAIT_OBJECT_0) {
                    CancelIoEx(port, &ov);
                    (void)GetOverlappedResult(port, &ov, &bytes_returned, TRUE);
                    break;
                }
                if (!GetOverlappedResult(port, &ov, &bytes_returned, FALSE)) {
                    break;
                }
                if (bytes_returned < expected_size) {
                    EnterCriticalSection(&g_ctx_lock);
                    g_service_ctx.health.rejected_messages += 1u;
                    LeaveCriticalSection(&g_ctx_lock);
                    continue;
                }
            } else if (FAILED(hr)) {
                break;
            }

            EnterCriticalSection(&g_ctx_lock);
            (void)sentinel_svc_ingest_driver_record(
                &g_service_ctx,
                &kmsg.record,
                sizeof(SentinelDriverRecordWire)
            );
            LeaveCriticalSection(&g_ctx_lock);
        }

        CloseHandle(port);
        port = INVALID_HANDLE_VALUE;
        EnterCriticalSection(&g_ctx_lock);
        sentinel_svc_set_driver_connected(&g_service_ctx, 0u);
        LeaveCriticalSection(&g_ctx_lock);
    }

    CloseHandle(msg_event);
    return 0;
}

static int read_exact_pipe(HANDLE pipe, HANDLE io_event, void* buf, DWORD len) {
    DWORD total = 0;
    BYTE* ptr = (BYTE*)buf;
    while (total < len) {
        OVERLAPPED ov;
        DWORD chunk = 0;
        HANDLE handles[2];
        DWORD wait_res;
        memset(&ov, 0, sizeof(ov));
        ResetEvent(io_event);
        ov.hEvent = io_event;
        if (!ReadFile(pipe, ptr + total, len - total, &chunk, &ov)) {
            if (GetLastError() != ERROR_IO_PENDING) {
                return 0;
            }
            handles[0] = g_stop_event;
            handles[1] = io_event;
            wait_res = WaitForMultipleObjects(2, handles, FALSE, SENTINEL_PIPE_IO_TIMEOUT_MS);
            if (wait_res != WAIT_OBJECT_0 + 1 || !GetOverlappedResult(pipe, &ov, &chunk, FALSE)) {
                CancelIoEx(pipe, &ov);
                (void)GetOverlappedResult(pipe, &ov, &chunk, TRUE);
                return 0;
            }
        }
        if (chunk == 0) {
            return 0;
        }
        total += chunk;
    }
    return 1;
}

static int write_exact_pipe(HANDLE pipe, HANDLE io_event, const void* buf, DWORD len) {
    OVERLAPPED ov;
    DWORD written = 0;
    memset(&ov, 0, sizeof(ov));
    ResetEvent(io_event);
    ov.hEvent = io_event;
    if (!WriteFile(pipe, buf, len, &written, &ov)) {
        if (GetLastError() != ERROR_IO_PENDING ||
            !GetOverlappedResult(pipe, &ov, &written, TRUE)) {
            return 0;
        }
    }
    return written == len;
}

static void run_named_pipe_server_loop(void) {
    HANDLE connect_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE io_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (connect_event == NULL || io_event == NULL) {
        if (connect_event != NULL) {
            CloseHandle(connect_event);
        }
        if (io_event != NULL) {
            CloseHandle(io_event);
        }
        return;
    }

    while (WaitForSingleObject(g_stop_event, 0) == WAIT_TIMEOUT) {
        HANDLE pipe = create_restricted_named_pipe();
        OVERLAPPED ov;
        BOOL connected = FALSE;

        if (pipe == INVALID_HANDLE_VALUE) {
            WaitForSingleObject(g_stop_event, 250);
            continue;
        }

        memset(&ov, 0, sizeof(ov));
        ResetEvent(connect_event);
        ov.hEvent = connect_event;

        if (ConnectNamedPipe(pipe, &ov)) {
            connected = TRUE;
        } else {
            DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED) {
                connected = TRUE;
            } else if (err == ERROR_IO_PENDING) {
                HANDLE handles[2];
                DWORD wait_res;
                handles[0] = g_stop_event;
                handles[1] = connect_event;
                wait_res = WaitForMultipleObjects(2, handles, FALSE, INFINITE);
                if (wait_res == WAIT_OBJECT_0 + 1) {
                    DWORD dummy = 0;
                    connected = GetOverlappedResult(pipe, &ov, &dummy, FALSE);
                } else {
                    DWORD dummy = 0;
                    CancelIoEx(pipe, &ov);
                    (void)GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                }
            }
        }

        if (connected) {
            uint32_t authorized = authenticate_named_pipe_client(pipe);
            EnterCriticalSection(&g_ctx_lock);
            sentinel_svc_set_engine_connected(&g_service_ctx, authorized);
            LeaveCriticalSection(&g_ctx_lock);

            while (WaitForSingleObject(g_stop_event, 0) == WAIT_TIMEOUT) {
                SentinelIpcMessage req;
                SentinelIpcMessage reply;
                if (!read_exact_pipe(pipe, io_event, &req, (DWORD)sizeof(req))) {
                    EnterCriticalSection(&g_ctx_lock);
                    sentinel_svc_record_disconnect(&g_service_ctx);
                    LeaveCriticalSection(&g_ctx_lock);
                    break;
                }
                EnterCriticalSection(&g_ctx_lock);
                (void)sentinel_svc_handle_rpc_request(&g_service_ctx, &req, authorized, &reply);
                LeaveCriticalSection(&g_ctx_lock);
                if (!write_exact_pipe(pipe, io_event, &reply, (DWORD)sizeof(reply)) || !authorized) {
                    break;
                }
            }

            EnterCriticalSection(&g_ctx_lock);
            sentinel_svc_set_engine_connected(&g_service_ctx, 0u);
            LeaveCriticalSection(&g_ctx_lock);
            FlushFileBuffers(pipe);
            DisconnectNamedPipe(pipe);
        }

        CloseHandle(pipe);
    }

    CloseHandle(io_event);
    CloseHandle(connect_event);
}

static void WINAPI service_main(DWORD argc, LPSTR* argv) {
    HANDLE port_thread = NULL;
    (void)argc;
    (void)argv;

    memset(&g_service_status, 0, sizeof(g_service_status));
    g_service_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status_handle = RegisterServiceCtrlHandlerExA("SentinelService", service_ctrl_handler, NULL);
    if (g_status_handle == NULL) {
        return;
    }

    report_service_status(SERVICE_START_PENDING, NO_ERROR, 3000);
    InitializeCriticalSection(&g_ctx_lock);
    sentinel_svc_init(&g_service_ctx);
    sentinel_svc_start(&g_service_ctx);

    g_stop_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (g_stop_event == NULL) {
        sentinel_svc_stop(&g_service_ctx);
        DeleteCriticalSection(&g_ctx_lock);
        report_service_status(SERVICE_STOPPED, GetLastError(), 0);
        return;
    }

    try_init_wfp_audit_policy();
    port_thread = CreateThread(NULL, 0, filter_port_worker, NULL, 0, NULL);
    report_service_status(SERVICE_RUNNING, NO_ERROR, 0);

    run_named_pipe_server_loop();

    if (port_thread != NULL) {
        WaitForSingleObject(port_thread, 3000);
        CloseHandle(port_thread);
    }
    shutdown_wfp_client();
    CloseHandle(g_stop_event);
    sentinel_svc_stop(&g_service_ctx);
    DeleteCriticalSection(&g_ctx_lock);
    report_service_status(SERVICE_STOPPED, NO_ERROR, 0);
}

int main(int argc, char** argv) {
    SERVICE_TABLE_ENTRYA table[] = {
        {"SentinelService", (LPSERVICE_MAIN_FUNCTIONA)service_main},
        {NULL, NULL}
    };
    if (argc > 1 && strcmp(argv[1], "--console-ipc") == 0) {
        HANDLE port_thread = NULL;
        InitializeCriticalSection(&g_ctx_lock);
        sentinel_svc_init(&g_service_ctx);
        sentinel_svc_start(&g_service_ctx);
        g_stop_event = CreateEventA(NULL, TRUE, FALSE, NULL);
        try_init_wfp_audit_policy();
        port_thread = CreateThread(NULL, 0, filter_port_worker, NULL, 0, NULL);
        printf("SentinelService console IPC listening on %s\n", SENTINEL_IPC_PIPE_NAME);
        fflush(stdout);
        run_named_pipe_server_loop();
        if (port_thread != NULL) {
            WaitForSingleObject(port_thread, 3000);
            CloseHandle(port_thread);
        }
        shutdown_wfp_client();
        if (g_stop_event != NULL) {
            CloseHandle(g_stop_event);
        }
        sentinel_svc_stop(&g_service_ctx);
        DeleteCriticalSection(&g_ctx_lock);
        return 0;
    }
    if (!StartServiceCtrlDispatcherA(table)) {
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

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "sentinel_service.h"

#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

static volatile sig_atomic_t g_posix_stop = 0;

static void handle_posix_signal(int sig) {
    (void)sig;
    g_posix_stop = 1;
}

static uint32_t authorize_posix_peer(int fd) {
#ifdef SO_PEERCRED
    struct ucred cred;
    socklen_t len = (socklen_t)sizeof(cred);
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        return 0u;
    }
    return (cred.uid == geteuid() || cred.uid == 0) ? 1u : 0u;
#else
    (void)fd;
    return 1u;
#endif
}

static int read_exact_fd(int fd, void* buf, size_t len) {
    size_t total = 0u;
    uint8_t* ptr = (uint8_t*)buf;
    while (total < len) {
        ssize_t n = read(fd, ptr + total, len - total);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return 0;
        }
        total += (size_t)n;
    }
    return 1;
}

static int write_exact_fd(int fd, const void* buf, size_t len) {
    size_t total = 0u;
    const uint8_t* ptr = (const uint8_t*)buf;
    while (total < len) {
        ssize_t n = write(fd, ptr + total, len - total);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return 0;
        }
        total += (size_t)n;
    }
    return 1;
}

static int bind_unix_socket(const char* path) {
    int fd;
    struct sockaddr_un addr;

    if (path == NULL || strlen(path) >= sizeof(addr.sun_path)) {
        return -1;
    }
    unlink(path);
    fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -1;
    }
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path, strlen(path) + 1u);
    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    chmod(path, 0600);
    if (listen(fd, 8) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char** argv) {
    const char* ipc_sock_path = NULL;
    const char* drv_sock_path = NULL;
    const char* mock_path = NULL;
    int i;
    SentinelServiceContext ctx;
    SentinelServiceHealth health;

    for (i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--ipc-socket") == 0 && i + 1 < argc) {
            ipc_sock_path = argv[++i];
        } else if (strcmp(argv[i], "--driver-socket") == 0 && i + 1 < argc) {
            drv_sock_path = argv[++i];
        } else if (strcmp(argv[i], "--emit-mock") == 0 && i + 1 < argc) {
            mock_path = argv[++i];
        }
    }

    sentinel_svc_init(&ctx);
    sentinel_svc_start(&ctx);

    if (mock_path != NULL) {
        sentinel_svc_emit_mock_event(&ctx, mock_path, SENTINEL_FLAG_MODIFIED, 68u, 1000000u);
    }

    if (ipc_sock_path != NULL) {
        int ipc_srv = bind_unix_socket(ipc_sock_path);
        int drv_srv = (drv_sock_path != NULL) ? bind_unix_socket(drv_sock_path) : -1;

        if (ipc_srv < 0) {
            fprintf(stderr, "Failed to bind IPC socket %s\n", ipc_sock_path);
            return 1;
        }

        signal(SIGINT, handle_posix_signal);
        signal(SIGTERM, handle_posix_signal);
        printf("READY %s\n", ipc_sock_path);
        fflush(stdout);

        while (!g_posix_stop) {
            fd_set rfds;
            struct timeval tv;
            int maxfd = ipc_srv;
            int sel;

            FD_ZERO(&rfds);
            FD_SET(ipc_srv, &rfds);
            if (drv_srv >= 0) {
                FD_SET(drv_srv, &rfds);
                if (drv_srv > maxfd) {
                    maxfd = drv_srv;
                }
            }
            tv.tv_sec = 0;
            tv.tv_usec = 100000;
            sel = select(maxfd + 1, &rfds, NULL, NULL, &tv);
            if (sel <= 0) {
                continue;
            }

            if (drv_srv >= 0 && FD_ISSET(drv_srv, &rfds)) {
                int dfd = accept(drv_srv, NULL, NULL);
                if (dfd >= 0) {
                    uint32_t drv_auth = authorize_posix_peer(dfd);
                    if (drv_auth) {
                        SentinelDriverRecordWire rec;
                        sentinel_svc_set_driver_connected(&ctx, 1u);
                        while (read_exact_fd(dfd, &rec, sizeof(rec))) {
                            SentinelStatusCode st = sentinel_svc_ingest_driver_record(&ctx, &rec, sizeof(rec));
                            uint32_t st_wire = (uint32_t)st;
                            (void)write_exact_fd(dfd, &st_wire, sizeof(st_wire));
                        }
                        sentinel_svc_set_driver_connected(&ctx, 0u);
                    } else {
                        ctx.health.rejected_messages += 1u;
                    }
                    close(dfd);
                }
            }

            if (FD_ISSET(ipc_srv, &rfds)) {
                int cfd = accept(ipc_srv, NULL, NULL);
                if (cfd >= 0) {
                    SentinelIpcMessage req;
                    SentinelIpcMessage reply;
                    uint32_t authorized = authorize_posix_peer(cfd);
                    sentinel_svc_set_engine_connected(&ctx, authorized);
                    while (read_exact_fd(cfd, &req, sizeof(req))) {
                        sentinel_svc_handle_rpc_request(&ctx, &req, authorized, &reply);
                        if (!write_exact_fd(cfd, &reply, sizeof(reply)) || !authorized) {
                            break;
                        }
                    }
                    sentinel_svc_set_engine_connected(&ctx, 0u);
                    close(cfd);
                }
            }
        }

        close(ipc_srv);
        unlink(ipc_sock_path);
        if (drv_srv >= 0) {
            close(drv_srv);
            unlink(drv_sock_path);
        }
        sentinel_svc_stop(&ctx);
        return 0;
    }

    sentinel_svc_emit_mock_event(&ctx, "/tmp/sentinel_smoke.txt", SENTINEL_FLAG_MODIFIED, 68u, 1000000u);
    health = sentinel_svc_get_health(&ctx);
    printf("SentinelService portable core check: queue=%u events=%llu\n",
           health.queue_depth, (unsigned long long)health.events_received);
    sentinel_svc_stop(&ctx);
    return 0;
}

#endif
