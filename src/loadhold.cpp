#include <windows.h>
#include <stdio.h>
#include <wchar.h>

int wmain() {
    WCHAR path[MAX_PATH] = { 0 };
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    WCHAR* slash = wcsrchr(path, L'\\');
    if (slash) wcscpy_s(slash + 1, MAX_PATH - (slash + 1 - path), L"wincache_Dll.dll");
    else wcscpy_s(path, L"wincache_Dll.dll");
    HMODULE h = LoadLibraryW(path);
    wprintf(L"LOADHOLD pid=%lu module=%p\n", GetCurrentProcessId(), h);
    fflush(stdout);
    Sleep(120000);
    return 0;
}
