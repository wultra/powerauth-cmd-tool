/*
 * PowerAuth Desktop Authenticator
 * Copyright 2026 Wultra s.r.o.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef WULTRA_WIN32_H
#define WULTRA_WIN32_H

// Minimal declarations for the Windows x64 platform ABI. There is one calling
// convention on x64. Keep these declarations and build.sh's import lists in sync.
#include <stddef.h>

typedef int BOOL, LONG;
typedef unsigned int DWORD;
typedef wchar_t WCHAR;
typedef void *HANDLE, *HKEY;

typedef struct {
    DWORD nLength;
    void *lpSecurityDescriptor;
    BOOL bInheritHandle;
} SECURITY_ATTRIBUTES;

typedef struct {
    DWORD cb;
    WCHAR *lpReserved, *lpDesktop, *lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize;
    DWORD dwXCountChars, dwYCountChars, dwFillAttribute, dwFlags;
    unsigned short wShowWindow, cbReserved2;
    unsigned char *lpReserved2;
    HANDLE hStdInput, hStdOutput, hStdError;
} STARTUPINFOW;

typedef struct {
    HANDLE hProcess, hThread;
    DWORD dwProcessId, dwThreadId;
} PROCESS_INFORMATION;

_Static_assert(sizeof(void *) == 8 && sizeof(DWORD) == 4 && sizeof(WCHAR) == 2, "Windows x64 only");
_Static_assert(sizeof(SECURITY_ATTRIBUTES) == 24 && offsetof(SECURITY_ATTRIBUTES, bInheritHandle) == 16,
               "Unexpected SECURITY_ATTRIBUTES layout");
_Static_assert(sizeof(STARTUPINFOW) == 104 && offsetof(STARTUPINFOW, dwFlags) == 60 &&
               offsetof(STARTUPINFOW, hStdInput) == 80, "Unexpected STARTUPINFOW layout");
_Static_assert(sizeof(PROCESS_INFORMATION) == 24 && offsetof(PROCESS_INFORMATION, dwProcessId) == 16,
               "Unexpected PROCESS_INFORMATION layout");

#define TRUE                    1
#define FALSE                   0
#define ERROR_SUCCESS           0
#define ERROR_FILE_NOT_FOUND    2
#define WAIT_OBJECT_0           0
#define INFINITE                0xffffffffu
#define INVALID_HANDLE_VALUE    ((HANDLE)-1)
#define INVALID_FILE_ATTRIBUTES 0xffffffffu
#define OPEN_EXISTING           3
#define GENERIC_WRITE           0x40000000u
#define FILE_SHARE_READ         1
#define FILE_SHARE_WRITE        2
#define STARTF_USESTDHANDLES    0x100
#define CREATE_NO_WINDOW        0x08000000
#define MB_OK                   0
#define MB_ICONERROR            0x10
#define MB_ICONINFORMATION      0x40
#define SHCNE_ASSOCCHANGED      0x08000000
#define SHCNF_IDLIST            0
#define HKEY_CLASSES_ROOT       ((HKEY)(long long)(LONG)0x80000000u)
#define HKEY_CURRENT_USER       ((HKEY)(long long)(LONG)0x80000001u)
#define KEY_READ                0x20019
#define KEY_WRITE               0x20006
#define REG_CREATED_NEW_KEY     1
#define REG_SZ                  1
#define RRF_RT_REG_SZ           2

#define IMPORT __declspec(dllimport)

IMPORT WCHAR *GetCommandLineW(void);
IMPORT void ExitProcess(DWORD);
IMPORT DWORD GetModuleFileNameW(HANDLE, WCHAR *, DWORD);
IMPORT DWORD GetFileAttributesW(const WCHAR *);
IMPORT BOOL SetEnvironmentVariableW(const WCHAR *, const WCHAR *);
IMPORT BOOL CreatePipe(HANDLE *, HANDLE *, SECURITY_ATTRIBUTES *, DWORD);
IMPORT HANDLE CreateFileW(const WCHAR *, DWORD, DWORD, SECURITY_ATTRIBUTES *, DWORD, DWORD, HANDLE);
IMPORT BOOL WriteFile(HANDLE, const void *, DWORD, DWORD *, void *);
IMPORT BOOL CreateProcessW(const WCHAR *, WCHAR *, SECURITY_ATTRIBUTES *, SECURITY_ATTRIBUTES *,
                           BOOL, DWORD, void *, const WCHAR *, STARTUPINFOW *, PROCESS_INFORMATION *);
IMPORT BOOL CloseHandle(HANDLE);
IMPORT DWORD WaitForSingleObject(HANDLE, DWORD);
IMPORT BOOL GetExitCodeProcess(HANDLE, DWORD *);

IMPORT LONG RegOpenKeyExW(HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
IMPORT LONG RegCreateKeyExW(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD,
                            SECURITY_ATTRIBUTES *, HKEY *, DWORD *);
IMPORT LONG RegGetValueW(HKEY, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
IMPORT LONG RegSetKeyValueW(HKEY, const WCHAR *, const WCHAR *, DWORD, const void *, DWORD);
IMPORT LONG RegDeleteTreeW(HKEY, const WCHAR *);
IMPORT LONG RegCloseKey(HKEY);

IMPORT void SHChangeNotify(LONG, DWORD, const void *, const void *);
IMPORT int MessageBoxW(HANDLE, const WCHAR *, const WCHAR *, unsigned int);
IMPORT BOOL AllowSetForegroundWindow(DWORD);
#undef IMPORT
#endif
