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

#ifndef WULTRA_ARGUMENTS_H
#define WULTRA_ARGUMENTS_H

#include <stddef.h>

// Skip only the executable and separator. Preserve every quote and space in
// the argument tail, including the exact quoting required by the URI handler.
static inline const wchar_t *argumentTail(const wchar_t *line) {
    int quoted = 0;
    while (*line) {
        if (*line == L'"') quoted = !quoted;
        if (!quoted && (*line == L' ' || *line == L'\t')) break;
        ++line;
    }
    while (*line == L' ' || *line == L'\t') ++line;
    return line;
}

static inline int startsWith(const wchar_t *text, const wchar_t *prefix) {
    while (*prefix) if (*text++ != *prefix++) return 0;
    return 1;
}

static inline int equal(const wchar_t *a, const wchar_t *b) {
    while (*a && *a == *b) { ++a; ++b; }
    return *a == *b;
}

static inline size_t lengthOf(const wchar_t *text) {
    size_t size = 0;
    while (text[size]) ++size;
    return size;
}

// The destination always has a fixed capacity, including the trailing NUL.
// Use literal fragments so user-supplied paths cannot become format strings.
static inline int join(wchar_t *out, size_t capacity, const wchar_t *const parts[]) {
    size_t written = 0;
    for (; *parts; ++parts) {
        for (const wchar_t *s = *parts; *s; ++s) {
            if (written + 1 >= capacity) return 0;
            out[written++] = *s;
        }
    }
    if (written >= capacity) return 0;
    out[written] = 0;
    return 1;
}

#endif
