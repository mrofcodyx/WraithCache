#include <windows.h>
#include <stdio.h>
#include <wchar.h>

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) {
        wprintf(L"usage: childparent.exe <childprobe.exe>\n");
        return 2;
    }
    WCHAR dllPath[MAX_PATH] = { 0 };
    GetModuleFileNameW(nullptr, dllPath, MAX_PATH);
    WCHAR* slash = wcsrchr(dllPath, L'\\');
    if (slash) wcscpy_s(slash + 1, MAX_PATH - (slash + 1 - dllPath), L"wincache_Dll.dll");
    else wcscpy_s(dllPath, L"wincache_Dll.dll");
    HMODULE h = LoadLibraryW(dllPath);
    DWORD loadErr = GetLastError();
    if (!h) {
        h = GetModuleHandleW(L"wincache_Dll.dll");
        loadErr = h ? 0 : loadErr;
    }
    wprintf(L"PARENT_LOAD=%p err=%lu\n", h, loadErr);
    if (!h) return 3;

    WCHAR cmd[MAX_PATH * 2];
    _snwprintf_s(cmd, _countof(cmd), _TRUNCATE, L"\"%ls\"", argv[1]);
    STARTUPINFOW si;
    ZeroMemory(&si, sizeof(si));
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi;
    ZeroMemory(&pi, sizeof(pi));
    if (CreateProcessW(argv[1], cmd, nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, 8000);
        DWORD ec = 0;
        GetExitCodeProcess(pi.hProcess, &ec);
        wprintf(L"CHILD_EXIT=%lu\n", ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    } else {
        wprintf(L"CreateProcess error=%lu\n", GetLastError());
    }
    return 0;
}
