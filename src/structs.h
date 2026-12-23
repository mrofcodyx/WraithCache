#pragma once
#include <windows.h>
#include <winternl.h>
#include <amsi.h>

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif
#ifndef STATUS_NO_MORE_FILES
#define STATUS_NO_MORE_FILES 0x80000006
#endif
#ifndef STATUS_NO_SUCH_FILE
#define STATUS_NO_SUCH_FILE 0xC000000F
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED ((NTSTATUS)0xC0000022L)
#endif
#ifndef STATUS_OBJECT_NAME_NOT_FOUND
#define STATUS_OBJECT_NAME_NOT_FOUND ((NTSTATUS)0xC0000034L)
#endif

typedef NTSTATUS(NTAPI* typedefNtQueryDirectoryFile)(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, BOOLEAN ReturnSingleEntry,
    PUNICODE_STRING FileName, BOOLEAN RestartScan);

typedef NTSTATUS(NTAPI* typedefNtQueryDirectoryFileEx)(
    HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext,
    PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass, ULONG QueryFlags, PUNICODE_STRING FileName);

typedef NTSTATUS(NTAPI* typedefNtQuerySystemInformation)(
    SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation,
    ULONG SystemInformationLength, PULONG ReturnLength);

typedef BOOL(WINAPI* typedefEnumServiceGroupW)(
    SC_HANDLE serviceManager, DWORD serviceType, DWORD serviceState, LPBYTE services,
    DWORD servicesLength, LPDWORD bytesNeeded, LPDWORD servicesReturned,
    LPDWORD resumeHandle, LPVOID reserved);

typedef BOOL(WINAPI* typedefEnumServicesStatusExW)(
    SC_HANDLE serviceManager, SC_ENUM_TYPE infoLevel, DWORD serviceType, DWORD serviceState,
    LPBYTE services, DWORD servicesLength, LPDWORD bytesNeeded, LPDWORD servicesReturned,
    LPDWORD resumeHandle, LPCWSTR groupName);

typedef HRESULT(WINAPI* typedefAmsiScanBuffer)(
    HAMSICONTEXT context, void* buffer, ULONG length, const WCHAR* name,
    HAMSISESSION session, AMSI_RESULT* result);

typedef struct _RK_CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} RK_CLIENT_ID, *PRK_CLIENT_ID;

typedef NTSTATUS(NTAPI* typedefNtOpenProcess)(
    PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess,
    POBJECT_ATTRIBUTES ObjectAttributes, PRK_CLIENT_ID ClientId);

typedef NTSTATUS(NTAPI* typedefEnumServicesStatusA)(
    SC_HANDLE serviceManager, DWORD serviceType, DWORD serviceState,
    LPENUM_SERVICE_STATUSA services, DWORD servicesLength, LPDWORD bytesNeeded,
    LPDWORD servicesReturned, LPDWORD resumeHandle);

typedef NTSTATUS(NTAPI* typedefEnumServicesStatusW)(
    SC_HANDLE serviceManager, DWORD serviceType, DWORD serviceState,
    LPENUM_SERVICE_STATUSW services, DWORD servicesLength, LPDWORD bytesNeeded,
    LPDWORD servicesReturned, LPDWORD resumeHandle);

typedef BOOL(WINAPI* typedefEnumServicesStatusExA)(
    SC_HANDLE serviceManager, SC_ENUM_TYPE infoLevel, DWORD serviceType, DWORD serviceState,
    LPBYTE services, DWORD servicesLength, LPDWORD bytesNeeded, LPDWORD servicesReturned,
    LPDWORD resumeHandle, LPCSTR groupName);

/* Registry enumeration (used by NtEnumerateKey / NtEnumerateValueKey hooks). */
typedef enum _RK_KEY_INFORMATION_CLASS {
    RkKeyBasicInformation = 0,
    RkKeyNodeInformation = 1,
    RkKeyNameInformation = 3
} RK_KEY_INFORMATION_CLASS;

typedef enum _RK_KEY_VALUE_INFORMATION_CLASS {
    RkKeyValueBasicInformation = 0,
    RkKeyValueFullInformation = 1
} RK_KEY_VALUE_INFORMATION_CLASS;

typedef struct _RK_KEY_BASIC_INFORMATION {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex;
    ULONG NameLength;
    WCHAR Name[1];
} RK_KEY_BASIC_INFORMATION, *PRK_KEY_BASIC_INFORMATION;

typedef struct _RK_KEY_NODE_INFORMATION {
    LARGE_INTEGER LastWriteTime;
    ULONG TitleIndex;
    ULONG ClassOffset;
    ULONG ClassLength;
    ULONG NameLength;
    WCHAR Name[1];
} RK_KEY_NODE_INFORMATION, *PRK_KEY_NODE_INFORMATION;

typedef struct _RK_KEY_NAME_INFORMATION {
    ULONG NameLength;
    WCHAR Name[1];
} RK_KEY_NAME_INFORMATION, *PRK_KEY_NAME_INFORMATION;

typedef struct _RK_KEY_VALUE_BASIC_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG NameLength;
    WCHAR Name[1];
} RK_KEY_VALUE_BASIC_INFORMATION, *PRK_KEY_VALUE_BASIC_INFORMATION;

typedef struct _RK_KEY_VALUE_FULL_INFORMATION {
    ULONG TitleIndex;
    ULONG Type;
    ULONG DataOffset;
    ULONG DataLength;
    ULONG NameLength;
    WCHAR Name[1];
} RK_KEY_VALUE_FULL_INFORMATION, *PRK_KEY_VALUE_FULL_INFORMATION;

typedef NTSTATUS(NTAPI* typedefNtEnumerateKey)(
    HANDLE KeyHandle, ULONG Index, RK_KEY_INFORMATION_CLASS KeyInformationClass,
    PVOID KeyInformation, ULONG Length, PULONG ResultLength);

typedef NTSTATUS(NTAPI* typedefNtEnumerateValueKey)(
    HANDLE KeyHandle, ULONG Index, RK_KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass,
    PVOID KeyValueInformation, ULONG Length, PULONG ResultLength);

typedef struct _RK_THREAD_BASIC_INFORMATION {
    NTSTATUS ExitStatus;
    PVOID TebBaseAddress;
    RK_CLIENT_ID ClientId;
    KAFFINITY AffinityMask;
    LONG Priority;
    LONG BasePriority;
} RK_THREAD_BASIC_INFORMATION, *PRK_THREAD_BASIC_INFORMATION;

typedef NTSTATUS(NTAPI* typedefNtQueryInformationThread)(
    HANDLE ThreadHandle, ULONG ThreadInformationClass, PVOID ThreadInformation,
    ULONG ThreadInformationLength, PULONG ReturnLength);

typedef NTSTATUS(NTAPI* typedefNtResumeThread)(HANDLE ThreadHandle, PULONG PreviousSuspendCount);

/* ---- deny-access hooks (file / registry open) ---- */
typedef NTSTATUS(NTAPI* typedefNtCreateFile)(
    PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
    PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes,
    ULONG ShareAccess, ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer,
    ULONG EaLength);

typedef NTSTATUS(NTAPI* typedefNtOpenFile)(
    PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
    PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions);

typedef NTSTATUS(NTAPI* typedefNtOpenKey)(
    PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes);

typedef NTSTATUS(NTAPI* typedefNtOpenKeyEx)(
    PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
    ULONG OpenOptions);

typedef NTSTATUS(NTAPI* typedefNtQueryObject)(
    HANDLE Handle, ULONG ObjectInformationClass, PVOID ObjectInformation,
    ULONG ObjectInformationLength, PULONG ReturnLength);

/* ---- connection table filtering (Nsiproxy hook equivalent) ---- */
typedef DWORD(WINAPI* typedefGetExtendedTcpTable)(
    PVOID pTcpTable, PDWORD pdwSize, BOOL bOrder, ULONG ulAf, TCP_TABLE_CLASS TableClass,
    ULONG Reserved);

typedef DWORD(WINAPI* typedefGetExtendedUdpTable)(
    PVOID pUdpTable, PDWORD pdwSize, BOOL bOrder, ULONG ulAf, UDP_TABLE_CLASS TableClass,
    ULONG Reserved);

typedef DWORD(WINAPI* typedefGetTcpTable)(PVOID pTcpTable, PDWORD pdwSize, BOOL bOrder);
typedef DWORD(WINAPI* typedefGetUdpTable)(PVOID pUdpTable, PDWORD pdwSize, BOOL bOrder);
