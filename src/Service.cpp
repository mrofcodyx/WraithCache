#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <set>
#include <string>
#include <stdio.h>
#include "Service.h"
#include "config.h"
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "psapi.lib")

static BOOL ReadRemoteHeaderBase(HANDLE process, ULONG_PTR* outBase, DWORD* outRva);

static SERVICE_STATUS g_status;
static SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
static HANDLE g_stopEvent = nullptr;
static HANDLE g_workerThread = nullptr;
static HANDLE g_pipeThread = nullptr;
static std::set<DWORD> g_seenPids;

static BOOL IsWow64(HANDLE process) {
    BOOL wow = FALSE;
    if (IsWow64Process(process, &wow)) return wow;
    return FALSE;
}

BOOL InjectDLL(DWORD pid) {
    if (pid == 0 || pid == GetCurrentProcessId()) return FALSE;
    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, pid);
    if (!process) return FALSE;
    if (IsWow64(process)) {
        CloseHandle(process);
        return FALSE;
    }
    ULONG_PTR existingBase = 0;
    DWORD existingRva = 0;
    if (ReadRemoteHeaderBase(process, &existingBase, &existingRva)) {
        CloseHandle(process);
        return FALSE;
    }

    LPCWSTR dllPath = RK_DLL_PATH;
    SIZE_T bytes = (wcslen(dllPath) + 1) * sizeof(WCHAR);
    LPVOID remote = VirtualAllocEx(process, nullptr, bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!remote) {
        CloseHandle(process);
        return FALSE;
    }
    BOOL ok = FALSE;
    if (WriteProcessMemory(process, remote, dllPath, bytes, nullptr)) {
        FARPROC loadLib = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "LoadLibraryW");
        if (loadLib) {
            HANDLE thread = CreateRemoteThread(process, nullptr, 0,
                (LPTHREAD_START_ROUTINE)loadLib, remote, 0, nullptr);
            if (thread) {
                WaitForSingleObject(thread, 4000);
                CloseHandle(thread);
                ok = TRUE;
            }
        }
    }
    VirtualFreeEx(process, remote, 0, MEM_RELEASE);
    CloseHandle(process);
    return ok;
}

static BOOL ReadRemoteHeaderBase(HANDLE process, ULONG_PTR* outBase, DWORD* outRva) {
    HMODULE mods[1024] = { 0 };
    DWORD needed = 0;
    if (!EnumProcessModulesEx(process, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) return FALSE;
    if (!mods[0]) return FALSE;
    unsigned char hdr[RK_HEADER_SIZE] = { 0 };
    SIZE_T rd = 0;
    if (!ReadProcessMemory(process, (BYTE*)mods[0] + RK_HEADER_OFFSET, hdr, sizeof(hdr), &rd)
        || rd != sizeof(hdr)) return FALSE;
    ULONGLONG sig = 0;
    HMODULE base = nullptr;
    DWORD rva = 0;
    memcpy(&sig, hdr, sizeof(sig));
    memcpy(&base, hdr + 8, sizeof(base));
    memcpy(&rva, hdr + 16, sizeof(rva));
    if (sig != RK_HEADER_SIG || !base) return FALSE;
    if (outBase) *outBase = (ULONG_PTR)base;
    if (outRva) *outRva = rva;
    return TRUE;
}

static DWORD FindRemoteModuleBase(HANDLE process, LPCWSTR filename, ULONG_PTR* outBase, DWORD* outRva) {
    if (ReadRemoteHeaderBase(process, outBase, outRva)) return 1;
    if (outRva) *outRva = 0;
    HMODULE modules[1024];
    DWORD needed = 0;
    if (!EnumProcessModulesEx(process, modules, sizeof(modules), &needed, LIST_MODULES_ALL)) return 0;
    DWORD count = needed / sizeof(HMODULE);
    if (count > 1024) count = 1024;
    for (DWORD i = 0; i < count; i++) {
        WCHAR base[260] = { 0 };
        if (GetModuleBaseNameW(process, modules[i], base, 260)) {
            if (_wcsicmp(base, filename) == 0) {
                if (outBase) *outBase = (ULONG_PTR)modules[i];
                return 1;
            }
        }
    }
    return 0;
}

BOOL UnloadDLL(DWORD pid, LPCWSTR dllName) {
    if (pid == 0 || pid == GetCurrentProcessId()) return FALSE;
    HANDLE process = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, pid);
    if (!process) return FALSE;
    if (IsWow64(process)) {
        CloseHandle(process);
        return FALSE;
    }
    ULONG_PTR moduleBase = 0;
    DWORD unloadRva = 0;
    if (!FindRemoteModuleBase(process, dllName, &moduleBase, &unloadRva) || !moduleBase) {
        CloseHandle(process);
        return FALSE;
    }
    if (!unloadRva) {
        CloseHandle(process);
        return FALSE;
    }
    LPTHREAD_START_ROUTINE start =
        (LPTHREAD_START_ROUTINE)((BYTE*)moduleBase + unloadRva);
    BOOL ok = FALSE;
    HANDLE thread = CreateRemoteThread(process, nullptr, 0, start, nullptr, 0, nullptr);
    if (thread) {
        DWORD wr = WaitForSingleObject(thread, 5000);
        ok = (wr == WAIT_OBJECT_0);
        CloseHandle(thread);
    }
    CloseHandle(process);
    return ok;
}

static BOOL IsInList(const wchar_t* name) {
    for (size_t i = 0; i < sizeof(processToHook) / sizeof(processToHook[0]); i++) {
        if (_wcsicmp(name, processToHook[i]) == 0) return TRUE;
    }
    return FALSE;
}

DWORD GetPIDsAndInject() {
    DWORD injected = 0;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == 0) continue;
            if (!IsInList(pe.szExeFile)) continue;
            if (g_seenPids.count(pe.th32ProcessID)) continue;
            g_seenPids.insert(pe.th32ProcessID);
            if (InjectDLL(pe.th32ProcessID)) injected++;
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return injected;
}

DWORD WINAPI WorkerThread(LPVOID) {
    while (WaitForSingleObject(g_stopEvent, SLEEP_DELAY) == WAIT_TIMEOUT) {
        GetPIDsAndInject();
    }
    return 0;
}

DWORD WINAPI PipeThread(LPVOID) {
    while (WaitForSingleObject(g_stopEvent, 0) == WAIT_TIMEOUT) {
        HANDLE pipe = CreateNamedPipeW(RK_PIPE,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            4096, 4096, 0, nullptr);
        if (pipe == INVALID_HANDLE_VALUE) {
            Sleep(500);
            continue;
        }
        BOOL connected = ConnectNamedPipe(pipe, nullptr) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected) {
            char buffer[64] = { 0 };
            DWORD read = 0;
            if (ReadFile(pipe, buffer, sizeof(buffer) - 1, &read, nullptr) && read > 0) {
                unsigned long code = strtoul(buffer, nullptr, 16);
                if (code == RK_UNINSTALL) {
                    DisconnectNamedPipe(pipe);
                    CloseHandle(pipe);
                    UninstallRK();
                    return 0;
                }
            }
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
    return 0;
}

VOID UninstallRK() {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                if (IsInList(pe.szExeFile)) {
                    UnloadDLL(pe.th32ProcessID, RK_DLL_FILENAME);
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    if (g_stopEvent) SetEvent(g_stopEvent);
    Sleep(200);
    ExitProcess(0);
}

VOID WINAPI ControlHandler(DWORD request) {
    if (request == SERVICE_CONTROL_STOP || request == SERVICE_CONTROL_SHUTDOWN) {
        g_status.dwCurrentState = SERVICE_STOP_PENDING;
        SetServiceStatus(g_statusHandle, &g_status);
        if (g_stopEvent) SetEvent(g_stopEvent);
        return;
    }
    SetServiceStatus(g_statusHandle, &g_status);
}

VOID WINAPI ServiceMain(DWORD argc, LPWSTR* argv) {
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = SERVICE_START_PENDING;
    g_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    g_status.dwWin32ExitCode = 0;
    g_status.dwServiceSpecificExitCode = 0;
    g_status.dwCheckPoint = 0;
    g_status.dwWaitHint = 3000;

    g_statusHandle = RegisterServiceCtrlHandlerW(RK_SERVICE_NAME, ControlHandler);
    if (!g_statusHandle) return;
    SetServiceStatus(g_statusHandle, &g_status);

    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stopEvent) {
        g_status.dwCurrentState = SERVICE_STOPPED;
        SetServiceStatus(g_statusHandle, &g_status);
        return;
    }

    g_workerThread = CreateThread(nullptr, 0, WorkerThread, nullptr, 0, nullptr);
    g_pipeThread = CreateThread(nullptr, 0, PipeThread, nullptr, 0, nullptr);
    GetPIDsAndInject();

    g_status.dwCurrentState = SERVICE_RUNNING;
    g_status.dwCheckPoint = 0;
    g_status.dwWaitHint = 0;
    SetServiceStatus(g_statusHandle, &g_status);

    WaitForSingleObject(g_stopEvent, INFINITE);
    g_status.dwCurrentState = SERVICE_STOP_PENDING;
    SetServiceStatus(g_statusHandle, &g_status);
    WaitForSingleObject(g_workerThread, 2000);
    g_status.dwCurrentState = SERVICE_STOPPED;
    SetServiceStatus(g_statusHandle, &g_status);
}

int main() {
    SERVICE_TABLE_ENTRYW table[] = {
        { (LPWSTR)RK_SERVICE_NAME, (LPSERVICE_MAIN_FUNCTIONW)ServiceMain },
        { nullptr, nullptr }
    };
    if (!StartServiceCtrlDispatcherW(table)) {
        return 1;
    }
    return 0;
}
