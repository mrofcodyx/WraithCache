#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <wchar.h>

typedef struct _OBJDIR_INFORMATION {
    UNICODE_STRING ObjectName;
    UNICODE_STRING ObjectTypeName;
    BYTE Data[1];
} OBJDIR_INFORMATION, *POBJDIR_INFORMATION;

typedef NTSTATUS (NTAPI *PNtOpenDirectoryObject)(PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES);
typedef NTSTATUS (NTAPI *PNtQueryDirectoryObject)(HANDLE, POBJDIR_INFORMATION, ULONG, BOOLEAN, BOOLEAN, PULONG, PULONG);
typedef NTSTATUS (NTAPI *PNtClose)(HANDLE);

static void DirScan(PNtOpenDirectoryObject pOpen, PNtQueryDirectoryObject pQuery, PNtClose pClose, const wchar_t *dir)
{
    HANDLE h = NULL;
    UNICODE_STRING us;
    OBJECT_ATTRIBUTES oa;
    RtlInitUnicodeString(&us, dir);
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    NTSTATUS st = pOpen(&h, 0x0001 /* DIRECTORY_QUERY */, &oa);
    if (st < 0) { wprintf(L"== %s: open fail 0x%08lx\n", dir, st); return; }
    wchar_t buf[0x10000];
    ULONG ctx = 0, len = 0, total = 0;
    wprintf(L"== %s\n", dir);
    for (;;) {
        st = pQuery(h, (POBJDIR_INFORMATION)buf, sizeof(buf), TRUE, FALSE, &ctx, &len);
        if (st < 0) break;
        POBJDIR_INFORMATION d = (POBJDIR_INFORMATION)buf;
        if (!d->ObjectName.Buffer || !d->ObjectName.Length) break;
        wprintf(L"  %.*s  [%s]\n", d->ObjectName.Length / 2, d->ObjectName.Buffer,
                d->ObjectTypeName.Buffer ? d->ObjectTypeName.Buffer : L"?");
        total++;
        if (total > 4000) break;
    }
    wprintf(L"  total=%lu\n", total);
    pClose(h);
}

int wmain(int argc, wchar_t **argv)
{
    HMODULE n = GetModuleHandleW(L"ntdll.dll");
    PNtOpenDirectoryObject pOpen = (PNtOpenDirectoryObject)GetProcAddress(n, "NtOpenDirectoryObject");
    PNtQueryDirectoryObject pQuery = (PNtQueryDirectoryObject)GetProcAddress(n, "NtQueryDirectoryObject");
    PNtClose pClose = (PNtClose)GetProcAddress(n, "NtClose");
    if (!pOpen || !pQuery || !pClose) { wprintf(L"no exports\n"); return 1; }

    if (argc > 1 && _wcsicmp(argv[1], L"try") == 0) {
        const wchar_t *names[] = { L"\\\\.\\WincacheKm", L"\\\\.\\wincachekm", L"\0" };
        for (int i = 0; names[i][0]; i++) {
            HANDLE h = CreateFileW(names[i], GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
            wprintf(L"OPEN %-24s %s (err=%lu)\n", names[i], h == INVALID_HANDLE_VALUE ? L"FAIL" : L"OK", GetLastError());
            if (h != INVALID_HANDLE_VALUE) CloseHandle(h);
        }
        return 0;
    }

    DirScan(pOpen, pQuery, pClose, L"\\Device");
    DirScan(pOpen, pQuery, pClose, L"\\GLOBAL??");
    return 0;
}
