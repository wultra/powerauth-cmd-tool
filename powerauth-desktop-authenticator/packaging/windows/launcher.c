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

// Start the bundled Java runtime using only Windows system libraries.
#include "win32.h"
#include "link.h"

#define CAP 32768
#define TITLE L"Wultra Authenticator"
#define URL_CLASS L"Software\\Classes\\" LINK_SCHEME
#define COMMAND_KEY L"shell\\open\\command"
static WCHAR image[CAP], folder[CAP], java[CAP], jar[CAP], command[CAP];

// Setup surfaces failures in its own UI, including during silent installation.
static BOOL installing;

static int fail(const WCHAR *message) {
    if (!installing) MessageBoxW(NULL, message, TITLE, MB_ICONERROR | MB_OK);
    return 1;
}

static BOOL matches(HKEY key, const WCHAR *child, const WCHAR *name, const WCHAR *expected) {
    static WCHAR value[CAP];
    DWORD size = sizeof(value);
    return RegGetValueW(key, child, name, RRF_RT_REG_SZ, NULL, value, &size) == ERROR_SUCCESS
            && size == (lengthOf(expected) + 1) * sizeof(WCHAR) && equal(value, expected);
}

static BOOL store(HKEY key, const WCHAR *child, const WCHAR *name, const WCHAR *value) {
    DWORD size = (DWORD)((lengthOf(value) + 1) * sizeof(WCHAR));
    return RegSetKeyValueW(key, child, name, REG_SZ, value, size) == ERROR_SUCCESS;
}

// The handler belongs to this exact installation, not merely to a matching scheme.
static int registration(BOOL remove) {
    if (!LINK_SCHEME[0]) return fail(L"Browser links are disabled in this build.");
    if (!registrationCommand(command, CAP, image))
        return fail(L"The application path is too long.");

    HKEY key;
    LONG status = RegOpenKeyExW(HKEY_CURRENT_USER, URL_CLASS, 0, KEY_READ, &key);
    if (status == ERROR_SUCCESS) {
        BOOL owned = matches(key, NULL, L"AuthenticatorPath", image)
                && matches(key, COMMAND_KEY, NULL, command);
        RegCloseKey(key);
        if (!owned) return fail(L"Another application or installation owns this URL scheme. Nothing was changed.");
        if (remove && RegDeleteTreeW(HKEY_CURRENT_USER, URL_CLASS) != ERROR_SUCCESS)
            return fail(L"Could not remove the browser link registration.");
    } else if (status != ERROR_FILE_NOT_FOUND) {
        return fail(L"Cannot read the browser link registration.");
    } else if (!remove) {
        // Do not shadow a machine-wide handler with a per-user override.
        status = RegOpenKeyExW(HKEY_CLASSES_ROOT, LINK_SCHEME, 0, KEY_READ, &key);
        if (status == ERROR_SUCCESS) RegCloseKey(key);
        if (status != ERROR_FILE_NOT_FOUND)
            return fail(L"This URL scheme is already in use or unavailable. Nothing was changed.");
        DWORD disposition;
        status = RegCreateKeyExW(HKEY_CURRENT_USER, URL_CLASS, 0, NULL, 0, KEY_WRITE, NULL, &key, &disposition);
        if (status != ERROR_SUCCESS) return fail(L"Cannot register browser links for this user.");
        if (disposition != REG_CREATED_NEW_KEY) {
            RegCloseKey(key);
            return fail(L"Another application registered this URL scheme. Nothing was changed.");
        }
        BOOL ok = store(key, NULL, L"AuthenticatorPath", image)
                && store(key, NULL, NULL, L"URL:" TITLE)
                && store(key, COMMAND_KEY, NULL, command)
                && store(key, NULL, L"URL Protocol", L"");
        RegCloseKey(key);
        if (!ok) {
            RegDeleteTreeW(HKEY_CURRENT_USER, URL_CLASS);
            return fail(L"Could not complete the browser link registration.");
        }
    }
    SHChangeNotify(SHCNE_ASSOCCHANGED, SHCNF_IDLIST, NULL, NULL);
    if (installing) return 0;
    MessageBoxW(NULL, remove ? L"Browser link registration removed for this user."
                             : L"Browser links registered for this user. Keep this folder in place.",
                TITLE, MB_ICONINFORMATION | MB_OK);
    return 0;
}

// Write one bounded ASCII URI before launch and close the writer. Only the read
// handle and a NUL output handle are created inheritable. EOF ends the frame.
static BOOL inputPipe(STARTUPINFOW *startup, const char *payload, DWORD size) {
    SECURITY_ATTRIBUTES security = {sizeof(security), NULL, TRUE};
    HANDLE reader, writer;
    if (!CreatePipe(&reader, &writer, &security, 4096)) return FALSE;
    DWORD sent = 0;
    BOOL ok = WriteFile(writer, payload, size, &sent, NULL) && sent == size;
    CloseHandle(writer);
    HANDLE output = ok ? CreateFileW(L"NUL", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                     &security, OPEN_EXISTING, 0, NULL) : INVALID_HANDLE_VALUE;
    if (output == INVALID_HANDLE_VALUE) {
        CloseHandle(reader);
        return FALSE;
    }
    startup->dwFlags = STARTF_USESTDHANDLES;
    startup->hStdInput = reader;
    startup->hStdOutput = startup->hStdError = output;
    return TRUE;
}

static int launch(const WCHAR *args) {
    installing = equal(args, L"--install-links");
    DWORD length = GetModuleFileNameW(NULL, image, CAP);
    if (!length || length >= CAP) return fail(L"Cannot locate the application folder.");
    if (equal(args, L"--unregister-links")) return registration(TRUE);
    while (length && image[length - 1] != L'\\') --length;
    if (!length) return fail(L"Cannot locate the application folder.");
    for (DWORD i = 0; i < length; ++i) folder[i] = image[i];
    folder[length] = 0;

    BOOL handoff = startsWith(args, L"--open-link");
    if (startsWith(args, L"--browser-link-stdin")) return 2;
    const WCHAR *runtime = handoff ? L"java.exe" : L"javaw.exe";
    if (!join(java, CAP, (const WCHAR *[]){folder, L"runtime\\bin\\", runtime, NULL}) ||
        !join(jar, CAP, (const WCHAR *[]){folder, L"app\\wultra-authenticator.jar", NULL}) ||
        !join(command, CAP, (const WCHAR *[]){
                L"\"", java, L"\" -Dwultra.browserLinks=", LINK_SCHEME[0] ? L"true" : L"false",
                L" -jar \"", jar, L"\" ", handoff ? L"--browser-link-stdin" : args, NULL})) {
        return fail(L"The application path or command line is too long.");
    }
    if (GetFileAttributesW(jar) == INVALID_FILE_ATTRIBUTES ||
        GetFileAttributesW(java) == INVALID_FILE_ATTRIBUTES) {
        return fail(L"Application files are missing. Reinstall the app or extract the entire portable archive.");
    }
    if (installing || equal(args, L"--register-links")) return registration(FALSE);
    SetEnvironmentVariableW(L"JDK_JAVA_OPTIONS", NULL);
    SetEnvironmentVariableW(L"JAVA_TOOL_OPTIONS", NULL);
    SetEnvironmentVariableW(L"_JAVA_OPTIONS", NULL);
    STARTUPINFOW startup = {0};
    startup.cb = sizeof(startup);
    if (handoff) {
        char payload[MAX_LINK_BYTES];
        DWORD size = (DWORD)readLink(args, payload);
        if (!size) return 2;
        BOOL ok = inputPipe(&startup, payload, size);
        volatile char *secret = payload;
        for (DWORD i = 0; i < size; ++i) secret[i] = 0;
        if (!ok) return fail(L"Cannot send the browser link to the app.");
    }
    PROCESS_INFORMATION process = {0};
    BOOL started = CreateProcessW(java, command, NULL, NULL, handoff, handoff ? CREATE_NO_WINDOW : 0,
                                  NULL, folder, &startup, &process);
    if (handoff) {
        CloseHandle(startup.hStdInput);
        CloseHandle(startup.hStdOutput);
    }
    if (!started) return fail(L"Cannot start the bundled Windows x64 runtime. Check the installation and try again.");
    CloseHandle(process.hThread);
    // Do not leave the original URL visible in a long-lived launcher's command line.
    DWORD code = 0;
    if (handoff) AllowSetForegroundWindow(process.dwProcessId);
    else if (WaitForSingleObject(process.hProcess, INFINITE) != WAIT_OBJECT_0 ||
             !GetExitCodeProcess(process.hProcess, &code)) code = 1;
    CloseHandle(process.hProcess);
    return (int)code;
}

// A freestanding Windows executable has no C runtime startup code.
void launcherEntry(void) {
    ExitProcess((DWORD)launch(argumentTail(GetCommandLineW())));
}
