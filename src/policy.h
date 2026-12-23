#ifndef _POLICY_H
#define _POLICY_H
#include "requirements.h"

/* Runtime policy block: registry-backed configuration loaded by every
   injected DLL and refreshed by the watchdog thread. */

#define RK_POLICY_MAX 64
#define RK_POLICY_CCH 300

void PolicyInit(void);
void PolicyReload(void);
void PolicySetBypass(BOOL on);
BOOL PolicyBypassActive(void);

BOOL PolicyEnabled(void);
BOOL PolicyDenyAccess(void);
BOOL PolicyTrustedSelf(void);

BOOL PolicyHiddenImage(PCWSTR imageName);
BOOL PolicyHiddenLeaf(PCWSTR leaf);
BOOL PolicyHiddenKey(PCWSTR name);
BOOL PolicyHiddenValue(PCWSTR name);
BOOL PolicyProtectedPath(PCWSTR path);
BOOL PolicyProtectedRegLeaf(PCWSTR leaf);
BOOL PolicyProtectedRegPath(PCWSTR fullPath);
BOOL PolicyRegPathEntryConfigured(void);

BOOL PolicyBlockedIpv4(DWORD addrNetOrder);
BOOL PolicyBlockedIpv6(const BYTE* addr16);

void PolicySetProtectedPids(const DWORD* pids, ULONG count);
BOOL PolicyIsProtectedPid(DWORD pid);

#endif
