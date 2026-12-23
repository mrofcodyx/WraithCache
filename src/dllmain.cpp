#include "pch.h"
#include "requirements.h"
#include "hooks.h"

static bool g_preparingUnload = false;
static HMODULE g_hSelf = nullptr;

extern "C" __declspec(dllexport) void WINAPI RkUnload() {
    HMODULE self = g_hSelf;
    if (!self) {
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCWSTR)&RkUnload, &self);
    }
    g_preparingUnload = true;
    StopHook();
    RestoreModuleInPeb();
    if (self) FreeLibraryAndExitThread(self, 0);
}

BOOL APIENTRY DllMain(HMODULE hinst, DWORD dwReason, LPVOID lpReserved) {
    switch (dwReason) {
    case DLL_PROCESS_ATTACH:
        DisableThreadLibraryCalls(hinst);
        if (IsMainHeaderPresent()) return FALSE;
        g_hSelf = hinst;
        if (!StartHook()) return FALSE;
        WriteMainModuleHeader(hinst);
        HideModuleFromPeb(hinst);
        break;
    case DLL_PROCESS_DETACH:
        ClearMainModuleHeader();
        /* Never block on the watchdog while holding the loader lock: the only
           supported teardown path is RkUnload, which detaches before unload. */
        if (!g_preparingUnload && lpReserved == nullptr) StopWatchdogOnly();
        break;
    }
    return TRUE;
}
