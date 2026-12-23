#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdio.h>
#include <string.h>
#include "config.h"
#pragma comment(lib, "psapi.lib")

static BOOL UnloadFromPid(DWORD pid, LPCWSTR dllName) {
    if (pid == 0 || pid == GetCurrentProcessId()) return FALSE;
    HANDLE p = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, pid);
    if (!p) return FALSE;
    HMODULE mods[1024] = { 0 };
    DWORD needed = 0;
    if (EnumProcessModulesEx(p, mods, sizeof(mods), &needed, LIST_MODULES_ALL) && mods[0]) {
        unsigned char hdr[RK_HEADER_SIZE] = { 0 };
        SIZE_T rd = 0;
        if (ReadProcessMemory(p, (BYTE*)mods[0] + RK_HEADER_OFFSET, hdr, sizeof(hdr), &rd)
            && rd == sizeof(hdr)) {
            ULONGLONG sig = 0;
            HMODULE hbase = nullptr;
            DWORD unloadRva = 0;
            memcpy(&sig, hdr, sizeof(sig));
            memcpy(&hbase, hdr + 8, sizeof(hbase));
            memcpy(&unloadRva, hdr + 16, sizeof(unloadRva));
            if (sig == RK_HEADER_SIG && hbase && unloadRva) {
                ULONG_PTR base = (ULONG_PTR)hbase;
                LPTHREAD_START_ROUTINE start =
                    (LPTHREAD_START_ROUTINE)((BYTE*)base + unloadRva);
                HANDLE th = CreateRemoteThread(p, nullptr, 0, start, nullptr, 0, nullptr);
                BOOL ok = FALSE;
                if (th) {
                    DWORD wr = WaitForSingleObject(th, 5000);
                    ok = (wr == WAIT_OBJECT_0);
                    CloseHandle(th);
                }
                CloseHandle(p);
                return ok;
            }
        }
    }
    if (!EnumProcessModulesEx(p, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) {
        CloseHandle(p);
        return FALSE;
    }
    DWORD count = needed / sizeof(HMODULE);
    if (count > 1024) count = 1024;
    ULONG_PTR base = 0;
    for (DWORD i = 0; i < count; i++) {
        WCHAR name[260] = { 0 };
        if (GetModuleBaseNameW(p, mods[i], name, 260) && _wcsicmp(name, dllName) == 0) {
            base = (ULONG_PTR)mods[i];
            break;
        }
    }
    if (!base) { CloseHandle(p); return FALSE; }
    FARPROC freeLib = GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "FreeLibrary");
    BOOL ok = FALSE;
    if (freeLib) {
        HANDLE th = CreateRemoteThread(p, nullptr, 0, (LPTHREAD_START_ROUTINE)freeLib,
            (LPVOID)base, 0, nullptr);
        if (th) {
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
            ok = TRUE;
        }
    }
    CloseHandle(p);
    return ok;
}

static void UnloadAll() {
    for (int round = 0; round < 2; round++) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) return;
        PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                UnloadFromPid(pe.th32ProcessID, RK_DLL_FILENAME);
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        Sleep(200);
    }
}

static BOOL IsElevated() {
    BOOL elevated = FALSE;
    HANDLE token = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION e = { 0 };
        DWORD sz = sizeof(e);
        if (GetTokenInformation(token, TokenElevation, &e, sizeof(e), &sz)) elevated = e.TokenIsElevated;
        CloseHandle(token);
    }
    return elevated;
}

int main() {
    printf("[*] WinCache rootkit uninstaller v%s\n", RK_VERSION);
    if (!IsElevated()) {
        puts("[-] Administrator privilege required.");
        return 1;
    }

    HANDLE pipe = CreateFileW(RK_PIPE, GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    BOOL sent = FALSE;
    if (pipe != INVALID_HANDLE_VALUE) {
        const char msg[] = "0";
        DWORD written = 0;
        WriteFile(pipe, msg, 1, &written, nullptr);
        CloseHandle(pipe);
        Sleep(300);
        sent = TRUE;
        puts("[+] Unload signal sent.");
    } else {
        puts("[*] Service pipe not available; continuing with SCM cleanup.");
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (scm) {
        SC_HANDLE svc = OpenServiceW(scm, RK_SERVICE_NAME, SERVICE_STOP | DELETE | SERVICE_QUERY_STATUS);
        if (svc) {
            SERVICE_STATUS st = { 0 };
            if (!sent) ControlService(svc, SERVICE_CONTROL_STOP, &st);
            BOOL stopped = FALSE;
            for (int i = 0; i < 40; i++) {
                if (QueryServiceStatus(svc, &st)) {
                    if (st.dwCurrentState == SERVICE_STOPPED) { stopped = TRUE; break; }
                } else {
                    stopped = TRUE;
                    break;
                }
                Sleep(250);
            }
            if (stopped) puts("[+] Service stopped.");
            else puts("[!] Service stop wait timed out.");
            for (int i = 0; i < 20; i++) {
                if (DeleteService(svc)) { puts("[+] Service deleted."); break; }
                DWORD err = GetLastError();
                if (err == ERROR_SERVICE_MARKED_FOR_DELETE) { puts("[*] Service already marked for delete."); break; }
                Sleep(250);
            }
            CloseServiceHandle(svc);
        } else {
            printf("[*] OpenService: %lu\n", GetLastError());
        }
        CloseServiceHandle(scm);
        Sleep(300);
        UnloadAll();
        Sleep(300);
    } else {
        printf("[-] OpenSCManager failed: %lu\n", GetLastError());
        UnloadAll();
    }

    for (int i = 0; i < 60; i++) {
        DeleteFileW(RK_DLL_PATH);
        DeleteFileW(RK_SERVICE_PATH);
        if (GetFileAttributesW(RK_DLL_PATH) == INVALID_FILE_ATTRIBUTES &&
            GetFileAttributesW(RK_SERVICE_PATH) == INVALID_FILE_ATTRIBUTES) break;
        Sleep(250);
    }
    if (GetFileAttributesW(RK_DLL_PATH) == INVALID_FILE_ATTRIBUTES &&
        GetFileAttributesW(RK_SERVICE_PATH) == INVALID_FILE_ATTRIBUTES) {
        puts("[+] Files removed.");
    } else {
        puts("[!] Files still locked.");
    }
    if (RemoveDirectoryW(HIDE_PATH)) puts("[+] Directory removed.");
    else printf("[*] RemoveDirectory: %lu\n", GetLastError());

    puts("[+] Uninstall finished.");
    return 0;
}
