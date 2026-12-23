/* Unhooked control probe: same checks as rktest, but this image is NOT on the
   injection list, so it must see everything the rootkit hides. Used for A/B
   evidence that the filters are process-local (ring-3 limitation). */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <wchar.h>
#include <stdlib.h>
#include "config.h"
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

static BOOL TcpRowVisible(USHORT portHost) {
    DWORD size = 0;
    GetExtendedTcpTable(nullptr, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if (!size) return FALSE;
    void* buf = malloc(size);
    if (!buf) return FALSE;
    DWORD r = GetExtendedTcpTable(buf, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    BOOL found = FALSE;
    if (r == ERROR_SUCCESS) {
        auto* t = (PMIB_TCPTABLE_OWNER_PID)buf;
        for (DWORD i = 0; i < t->dwNumEntries; i++) {
            USHORT p = ntohs((USHORT)t->table[i].dwLocalPort);
            if (p == portHost) { found = TRUE; break; }
        }
    }
    free(buf);
    return found;
}

int wmain(void) {
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    sockaddr_in a = { 0 };
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(47123);
    SOCKET l1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bind(l1, (sockaddr*)&a, sizeof(a));
    listen(l1, 4);
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    connect(c, (sockaddr*)&a, sizeof(a));

    sockaddr_in b = { 0 };
    b.sin_family = AF_INET;
    b.sin_addr.s_addr = htonl(INADDR_ANY);
    b.sin_port = htons(47124);
    SOCKET l2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bind(l2, (sockaddr*)&b, sizeof(b));
    listen(l2, 4);

    HANDLE h = CreateFileW(RK_DLL_PATH, GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    BOOL fileOpen = h != INVALID_HANDLE_VALUE;
    if (fileOpen) CloseHandle(h);
    HKEY k = nullptr;
    BOOL regOpen = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
        L"SYSTEM\\CurrentControlSet\\Services\\wincache_rk", 0, KEY_READ, &k) == ERROR_SUCCESS;
    if (regOpen) RegCloseKey(k);

    wprintf(L"[*] netprobe (unhooked) pid=%lu\n", GetCurrentProcessId());
    wprintf(L"NET_LOOPBACK_VISIBLE=%d\n", TcpRowVisible(47123));
    wprintf(L"NET_ANY_VISIBLE=%d\n", TcpRowVisible(47124));
    wprintf(L"FILE_OPEN_ALLOWED=%d\n", fileOpen);
    wprintf(L"REG_OPEN_ALLOWED=%d\n", regOpen);
    return 0;
}
