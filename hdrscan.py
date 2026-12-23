import ctypes, ctypes.wintypes as wt, sys

k32 = ctypes.WinDLL('kernel32', use_last_error=True)
psapi = ctypes.WinDLL('psapi', use_last_error=True)

class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [('dwSize', wt.DWORD), ('cntUsage', wt.DWORD), ('th32ProcessID', wt.DWORD),
                ('th32DefaultHeapID', ctypes.c_void_p), ('th32ModuleID', wt.DWORD),
                ('cntThreads', wt.DWORD), ('th32ParentProcessID', wt.DWORD),
                ('pcPriClassBase', wt.LONG), ('dwFlags', wt.DWORD), ('szExeFile', wt.WCHAR * 260)]

k32.CreateToolhelp32Snapshot.restype = ctypes.c_void_p
k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
k32.Process32FirstW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
k32.Process32NextW.argtypes = [ctypes.c_void_p, ctypes.POINTER(PROCESSENTRY32W)]
k32.OpenProcess.restype = ctypes.c_void_p
k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
k32.ReadProcessMemory.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
psapi.EnumProcessModulesEx.argtypes = [ctypes.c_void_p, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD), wt.DWORD]

snap = k32.CreateToolhelp32Snapshot(0x2, 0)
pe = PROCESSENTRY32W(); pe.dwSize = ctypes.sizeof(pe)
ok = k32.Process32FirstW(snap, ctypes.byref(pe))
while ok:
    pid = pe.th32ProcessID
    h = k32.OpenProcess(0x0410, False, pid)  # VM_READ | QUERY_INFORMATION
    if h:
        mods = (ctypes.c_void_p * 4)()
        needed = wt.DWORD(0)
        if psapi.EnumProcessModulesEx(h, mods, ctypes.sizeof(mods), ctypes.byref(needed), 3):
            buf = ctypes.create_string_buffer(20)
            rd = ctypes.c_size_t(0)
            if k32.ReadProcessMemory(h, ctypes.c_void_p(mods[0] + 0x28), buf, 20, ctypes.byref(rd)) and rd.value == 20:
                sig = int.from_bytes(buf.raw[0:8], 'little')
                if sig == 0x4B524357:
                    base = int.from_bytes(buf.raw[8:16], 'little')
                    rva = int.from_bytes(buf.raw[16:20], 'little')
                    print(f'pid={pid} exe={pe.szExeFile} base={base:#x} rva={rva:#x}')
        k32.CloseHandle(h)
    ok = k32.Process32NextW(snap, ctypes.byref(pe))
k32.CloseHandle(snap)
