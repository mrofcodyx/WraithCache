#include <windows.h>

/* marker DLL for the kernel APC inject test: writes pid + own module path */
BOOL WINAPI DllMain(HINSTANCE hInst, DWORD reason, LPVOID reserved)
{
    if (reason == DLL_PROCESS_ATTACH) {
        char mod[260];
        char buf[400];
        DWORD n;
        HANDLE f;
        mod[0] = 0;
        GetModuleFileNameA(NULL, mod, sizeof(mod));
        n = wsprintfA(buf, "INJ pid=%lu module=%s dll=%p\r\n", GetCurrentProcessId(), mod, (void*)hInst);
        f = CreateFileA("C:\\UmbraLab\\km\\inj.txt", GENERIC_WRITE, FILE_SHARE_READ, NULL,
                        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD w = 0;
            WriteFile(f, buf, n, &w, NULL);
            CloseHandle(f);
        }
    }
    return TRUE;
}
