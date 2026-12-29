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

// Run on a build host with: cc -std=c17 link_test.c -o link_test && ./link_test
#include <assert.h>
#include <string.h>
#include <wchar.h>
#include "link.h"

int main(void) {
    assert(equal(argumentTail(L"launcher.exe"), L""));
    assert(equal(argumentTail(L"\"C:\\Some Folder\\launcher.exe\"\t  --config \"C:\\My File.json\""),
                 L"--config \"C:\\My File.json\""));
    assert(equal(argumentTail(L"\"Žluťoučký kůň.exe\" --install-links"), L"--install-links"));
    assert(equal(argumentTail(L"app.exe  --open-link \"uri\" --extra"), L"--open-link \"uri\" --extra"));
    assert(equal(argumentTail(L"\"unterminated --install-links"), L""));
    wchar_t result[4] = {L'x', L'x', L'x', L'x'};
    assert(join(result, 4, (const wchar_t *[]){L"a", L"", L"bc", NULL}));
    assert(equal(result, L"abc"));
    assert(!join(result, 4, (const wchar_t *[]){L"abc", L"d", NULL}));
    assert(!join(result, 0, (const wchar_t *[]){NULL}));

    wchar_t handler[128];
    assert(registrationCommand(handler, 128, L"C:\\Žába 100%\\Wultra Authenticator.exe"));
    assert(wcscmp(handler, L"\"C:\\Žába 100%\\Wultra Authenticator.exe\" --open-link \"%1\"") == 0);
    assert(!registrationCommand(handler, wcslen(handler), L"C:\\Žába 100%\\Wultra Authenticator.exe"));

    char payload[MAX_LINK_BYTES];
    const wchar_t valid[] = L"--open-link \"wultra-authenticator://operation?oid=abc._-~2&potp=000123\"";
    const char expected[] = "wultra-authenticator://operation?oid=abc._-~2&potp=000123";
    assert(readLink(valid, payload) == sizeof(expected) - 1);
    assert(!memcmp(payload, expected, sizeof(expected) - 1));
    assert(readLink(L"--open-link \"WULTRA-Authenticator://Operation/?potp=01234567&oid=123\"", payload));
    const wchar_t *invalid[] = {
        L"", L"--open-link", L"--open-link \"", L"--open-link \"\"",
        L"--open-link \"wultra-authenticator://operation?oid=abc&potp=000123\" --debug",
        L"--open-link \"wultra-authenticator://operation?oid=abc&potp=000123\" \"--unmasked\"",
        L"--open-link \"wultra-authenticator://operation?oid=abc&potp=000123\" \"--config other.json\"",
        L"--open-link \"wultra-authenticator://operation?oid=abc&potp=000123&x=a b\"",
        L"--open-link \"wultra-authenticator://operation?oid=abc%22&potp=000123\"",
        L"--open-link \"wultra-authenticator://operation?oid=abc\n&potp=000123\"",
        L"--open-link \"wultra-authenticator://operation?oid=abc\u010D&potp=000123\"",
        L"--open-link \"wultra-authenticator://operation?oid=abc&potp=000123#fragment\"",
        L"--open-link \"wultra-authenticator://operation/path?oid=abc&potp=000123\"",
        L"--open-link \"wultra-authenticator://operation.invalid?oid=abc&potp=000123\"",
        L"--open-link \"example-bank-key://operation?oid=abc&potp=000123\"",
        L"--open-link \"https://example.org/operation?oid=abc&potp=000123\""
    };
    for (size_t i = 0; i < sizeof(invalid)/sizeof(invalid[0]); ++i) assert(!readLink(invalid[i], payload));

    wchar_t oversized[MAX_LINK_BYTES + 32] = L"--open-link \"wultra-authenticator://operation?oid=";
    size_t end = wcslen(L"--open-link \"") + MAX_LINK_BYTES;
    for (size_t i = wcslen(oversized); i < end; i++) oversized[i] = L'0';
    oversized[end] = L'"';
    assert(readLink(oversized, payload) == MAX_LINK_BYTES);
    oversized[end++] = L'0';
    oversized[end] = L'"';
    assert(!readLink(oversized, payload));
}
