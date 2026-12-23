
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#define DIRECTORY_QUERY 0x0001

typedef struct { UNICODE_STRING Name; UNICODE_STRING TypeName; } OBJDIR_INFO;
typedef NTSTATUS (NTAPI *pNtOpenDirectoryObject)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (NTAPI *pNtQueryDirectoryObject)(HANDLE, PVOID, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
typedef NTSTATUS (NTAPI *pQSI)(ULONG, PVOID, ULONG, PULONG);

#pragma pack(push, 1)
typedef struct {
    PVOID Section; PVOID MappedBase; PVOID ImageBase; ULONG ImageSize; ULONG Flags;
    USHORT LoadOrderIndex; USHORT InitOrderIndex; USHORT LoadCount; USHORT OffsetToFileName;
    UCHAR FullPathName[256];
} RTL_MOD;
#pragma pack(pop)

int wmain(void) {
    HMODULE n = GetModuleHandleW(L"ntdll.dll");
    pNtOpenDirectoryObject openDir = (pNtOpenDirectoryObject)GetProcAddress(n, "NtOpenDirectoryObject");
    pNtQueryDirectoryObject qDir = (pNtQueryDirectoryObject)GetProcAddress(n, "NtQueryDirectoryObject");

    UNICODE_STRING dn; WCHAR b[] = L"\\Driver";
    dn.Buffer = b; dn.Length = (USHORT)(wcslen(b)*2); dn.MaximumLength = dn.Length + 2;
    OBJECT_ATTRIBUTES oa; InitializeObjectAttributes(&oa, &dn, OBJ_CASE_INSENSITIVE, NULL, NULL);
    HANDLE h = NULL;
    NTSTATUS st = openDir(&h, DIRECTORY_QUERY, &oa);
    printf("DRV_OBJ open=0x%08x", st);
    int total = 0, hits = 0;
    if (NT_SUCCESS(st)) {
        static BYTE buf[0x20000];
        ULONG ctx = 0, len = 0;
        while (1) {
            st = qDir(h, buf, sizeof buf, TRUE, FALSE, &ctx, &len);
            if (st != 0) break;
            OBJDIR_INFO* i = (OBJDIR_INFO*)buf;
            while (i->Name.Buffer != NULL) {
                total++;
                char nm[128] = {0};
                WideCharToMultiByte(CP_ACP, 0, i->Name.Buffer, i->Name.Length/2, nm, 127, NULL, NULL);
                if (strstr(nm, "wincache") || strstr(nm, "wcboot")) { printf(" \\Driver\\%s", nm); hits++; }
                i++;
            }
        }
    }
    printf(" total=%d hits=%d\n", total, hits);

    pQSI qsi = (pQSI)GetProcAddress(n, "NtQuerySystemInformation");
    ULONG sz = 4 * 1024 * 1024; BYTE* mb = malloc(sz); ULONG need = 0;
    st = qsi(11, mb, sz, &need);
    if (NT_SUCCESS(st)) {
        ULONG cnt = *(ULONG*)mb; int mh = 0;
        for (ULONG i = 0; i < cnt && i < 1024; i++) {
            RTL_MOD* m = (RTL_MOD*)(mb + 8 + (size_t)i * 296);
            const char* im = (const char*)m->FullPathName;
            if (strstr(im, "wincache") || strstr(im, "wcboot")) { printf("MOD_HIT %s\n", im); mh++; }
        }
        printf("MODS total=%lu hits=%d\n", cnt, mh);
    } else printf("MODS qsi=0x%08x\n", st);

    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    SC_HANDLE svc = OpenServiceW(scm, L"wincache_km", SERVICE_QUERY_STATUS);
    printf("SVC wincache_km exists=%d err=%lu\n", svc != NULL, svc ? 0 : GetLastError());
    if (svc) CloseServiceHandle(svc);
    svc = OpenServiceW(scm, L"wcboot", SERVICE_QUERY_STATUS);
    printf("SVC wcboot exists=%d err=%lu\n", svc != NULL, svc ? 0 : GetLastError());
    if (svc) CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return 0;
}
