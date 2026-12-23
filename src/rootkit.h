#ifndef _ROOTKIT_H
#define _ROOTKIT_H
#include "requirements.h"

BOOL CheckPrefix(PCWSTR src);
BOOL IsHiddenName(PCWSTR name);
BOOL IsMainHeaderPresent();
void WriteMainModuleHeader(HMODULE self);
void ClearMainModuleHeader();
void HideModuleFromPeb(HMODULE self);
void RestoreModuleInPeb();

#endif
