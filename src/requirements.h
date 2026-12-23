#ifndef _REQUIREMENTS_H
#define _REQUIREMENTS_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <winternl.h>
#include <stdio.h>
#include <shlwapi.h>
#include <amsi.h>
#include "structs.h"
#include "detours.h"
#include "config.h"
#include "hooks.h"
#include "policy.h"
#include "rootkit.h"
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "detours.lib")
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "ws2_32.lib")

#endif
