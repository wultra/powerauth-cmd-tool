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

#ifndef WULTRA_LINK_H
#define WULTRA_LINK_H

#include "arguments.h"

#ifndef LINK_SCHEME
#define LINK_SCHEME L"wultra-authenticator"
#endif

#define MAX_LINK_BYTES 1024

// Windows substitutes %1 when the user opens a registered browser link.
static inline int registrationCommand(wchar_t *out, size_t capacity, const wchar_t *image) {
    return join(out, capacity, (const wchar_t *[]){L"\"", image, L"\" --open-link \"%1\"", NULL});
}

// Windows can split a URL into multiple arguments. Accept only the exact
// registered form. Never append browser input to the Java command line.
static size_t readLink(const wchar_t *args, char payload[MAX_LINK_BYTES]) {
    static const wchar_t prefix[] = L"--open-link \"";
    static const wchar_t target[] = LINK_SCHEME L"://operation";
    size_t skip = lengthOf(prefix), targetLength = lengthOf(target);
    if (!LINK_SCHEME[0] || !startsWith(args, prefix)) return 0;
    const wchar_t *uri = args + skip;
    size_t n = lengthOf(uri);
    if (n <= targetLength + 1 || n > MAX_LINK_BYTES + 1 || uri[n-1] != L'"') return 0;
    --n;
    for (size_t i = 0; i < n; ++i) {
        wchar_t c = uri[i];
        if (i < targetLength) {
            if (c >= L'A' && c <= L'Z') c += L'a' - L'A';
            if (c != target[i]) return 0;
        } else if (i == targetLength) {
            if (c != L'?' && !(c == L'/' && uri[i+1] == L'?')) return 0;
        } else if (!(c >= L'a' && c <= L'z') && !(c >= L'A' && c <= L'Z') &&
                   !(c >= L'0' && c <= L'9') && c != L'-' && c != L'.' && c != L'_' &&
                   c != L'~' && c != L'&' && c != L'=' && c != L'?') return 0;
    }
    // ProximityProof performs the authoritative parameter, ID and OTP checks.
    for (size_t i = 0; i < n; ++i) payload[i] = (char)uri[i];
    return n;
}
#endif
