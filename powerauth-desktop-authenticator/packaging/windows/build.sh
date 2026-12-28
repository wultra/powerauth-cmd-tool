#!/bin/sh
# PowerAuth Desktop Authenticator
# Copyright 2026 Wultra s.r.o.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Cross-compile the Windows x64 launcher using Clang, LLD and llvm-rc.
# Supply the destination directory containing app.ico, app/ and runtime/.
set -eu
if [ "$#" -gt 1 ]; then echo "Usage: $0 [destination]" >&2; exit 2; fi
if [ "$#" = 1 ]; then dest=$(cd "$1" && pwd); fi
cd "$(dirname "$0")"
dest=${dest:-..}
scheme=${LINK_SCHEME-wultra-authenticator}
if [ -n "$scheme" ]; then
    case "$scheme" in *[!a-z0-9.-]*) echo "Invalid link scheme." >&2; exit 2 ;; esac
    if [ "${#scheme}" -gt 64 ] || ! printf '%s\n' "$scheme" | LC_ALL=C grep -Eq '^[a-z][a-z0-9]{0,30}([.-][a-z0-9]+)+$'; then
        echo "Expected a namespaced scheme from distribution.json." >&2
        exit 2
    fi
fi
tmp=$(mktemp -d ./build.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
cp "$dest/app.ico" "$tmp/app.ico"
cp launcher.rc launcher.manifest "$tmp/"
clang --target=x86_64-pc-windows-msvc -std=c17 -O2 -Wall -Wextra -Werror \
    -ffreestanding -nostdlibinc "-DLINK_SCHEME=L\"$scheme\"" -c launcher.c -o "$tmp/launcher.obj"

(
    cd "$tmp"
    llvm-rc /no-preprocess /fo launcher.res launcher.rc

    # Generate import records from Windows export names. No SDK, external
    # startup objects or runtime libraries are linked into the launcher.
    import_dll() {
        dll=$1
        shift
        printf '%s\n' "LIBRARY $dll.dll" EXPORTS "$@" > "$dll.def"
        lld-link /lib /machine:x64 "/def:$dll.def" "/out:$dll.lib"
    }
    import_dll KERNEL32 GetCommandLineW ExitProcess GetModuleFileNameW GetFileAttributesW \
        SetEnvironmentVariableW CreatePipe CreateFileW WriteFile CreateProcessW CloseHandle \
        WaitForSingleObject GetExitCodeProcess
    import_dll ADVAPI32 RegOpenKeyExW RegCreateKeyExW RegGetValueW RegSetKeyValueW RegDeleteTreeW RegCloseKey
    import_dll USER32 MessageBoxW AllowSetForegroundWindow
    import_dll SHELL32 SHChangeNotify
    lld-link /machine:x64 /subsystem:windows /entry:launcherEntry /nodefaultlib /manifest:no \
        /dynamicbase /highentropyva /nxcompat /timestamp:0 /out:launcher.exe launcher.obj launcher.res \
        KERNEL32.lib ADVAPI32.lib USER32.lib SHELL32.lib
)
mv "$tmp/launcher.exe" "$dest/Wultra Authenticator.exe"
if [ -n "$scheme" ]; then
    for action in Register Unregister; do
        mode=$(printf '%s' "$action" | tr '[:upper:]' '[:lower:]')
        printf '@echo off\r\nsetlocal DisableDelayedExpansion\r\n"%%~dp0Wultra Authenticator.exe" --%s-links\r\n' "$mode" > "$dest/$action browser links.cmd"
    done
else
    rm -f "$dest/Register browser links.cmd" "$dest/Unregister browser links.cmd"
fi
