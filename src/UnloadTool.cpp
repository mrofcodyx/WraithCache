#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdio.h>
#include <wchar.h>
#include <string.h>
#include "config.h"
#pragma comment(lib, "psapi.lib")

static BOOL UnloadOne(DWORD pid, LPCWSTR dllName) {
    if (pid == 0 || pid == GetCurrentProcessId()) return FALSE;
    HANDLE p = OpenProcess(PROCESS_CREATE_THREAD | PROCESS_VM_OPERATION | PROCESS_VM_WRITE |
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ | SYNCHRONIZE, FALSE, pid);
    if (!p) return FALSE;
    HMODULE mods[1024] = { 0 };
    DWORD needed = 0;
    if (!EnumProcessModulesEx(p, mods, sizeof(mods), &needed, LIST_MODULES_ALL)) {
        CloseHandle(p); return FALSE;
    }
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
            DWORD wr = WaitForSingleObject(th, 5000);
            if (wr == WAIT_OBJECT_0) ok = TRUE;
            CloseHandle(th);
        }
    }
    CloseHandle(p);
    return ok;
}

int wmain() {
    for (int round = 0; round < 3; round++) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) break;
        PROCESSENTRY32W pe; pe.dwSize = sizeof(pe);
        int n = 0;
        if (Process32FirstW(snap, &pe)) {
            do {
                if (UnloadOne(pe.th32ProcessID, L"wincache_Dll.dll")) {
                    wprintf(L"UNLOADED pid=%lu %ls\n", pe.th32ProcessID, pe.szExeFile);
                    n++;
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
        wprintf(L"round %d unloaded=%d\n", round, n);
        Sleep(500);
    }
    return 0;
}
