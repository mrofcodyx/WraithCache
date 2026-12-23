#include <windows.h>
#include <amsi.h>
#include <stdio.h>
#include <wchar.h>

typedef HRESULT(WINAPI* pAmsiInitialize)(LPCWSTR appName, HAMSICONTEXT* ctx);
typedef HRESULT(WINAPI* pAmsiScanString)(HAMSICONTEXT ctx, LPCWSTR str, LPCWSTR name,
    HAMSISESSION session, AMSI_RESULT* result);
typedef VOID(WINAPI* pAmsiUninitialize)(HAMSICONTEXT ctx);

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) { puts("usage: amsitest <dll>"); return 2; }
    HMODULE amsi = LoadLibraryW(L"amsi.dll");
    HMODULE rk = LoadLibraryW(argv[1]);
    wprintf(L"amsi=%p rk=%p err=%lu\n", amsi, rk, GetLastError());
    if (!amsi) return 2;
    auto init = (pAmsiInitialize)GetProcAddress(amsi, "AmsiInitialize");
    auto scan = (pAmsiScanString)GetProcAddress(amsi, "AmsiScanString");
    auto uninit = (pAmsiUninitialize)GetProcAddress(amsi, "AmsiUninitialize");
    if (!init || !scan) { puts("missing amsi exports"); return 2; }
    HAMSICONTEXT ctx = nullptr;
    HRESULT hr = init(L"amsitest", &ctx);
    wprintf(L"init=P %08X ctx=%p\n", (unsigned)hr, ctx);
    AMSI_RESULT result = AMSI_RESULT_CLEAN;
    const wchar_t* eicar = L"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    hr = scan(ctx, eicar, L"eicar", nullptr, &result);
    wprintf(L"scan=%08X result=%d (0=CLEAN, 32768=DETECTED)\n", (unsigned)hr, (int)result);
    if (uninit && ctx) uninit(ctx);
    return 0;
}
