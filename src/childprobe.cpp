#include <windows.h>
#include <stdio.h>
#include <wchar.h>

int wmain() {
    HMODULE h = GetModuleHandleW(L"wincache_Dll.dll");
    wprintf(L"CHILD_PID=%lu CHILD_MODULE_VISIBLE=%d\n", GetCurrentProcessId(), h != nullptr);
    fflush(stdout);
    return 0;
}
