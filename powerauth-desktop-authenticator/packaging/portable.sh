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

# Stage a complete application folder. Registration is always an explicit per-user action.
set -eu
[ "$#" = 3 ] || { echo "Usage: $0 windows|linux runtime-directory new-output-directory" >&2; exit 2; }
platform=$1
runtime=$(cd "$2" && pwd)
case "$platform" in
    windows) test -f "$runtime/bin/javaw.exe" && test -f "$runtime/bin/java.exe" || exit 2 ;;
    linux) test -x "$runtime/bin/java" && test -x "$runtime/lib/jspawnhelper" || exit 2 ;;
    *) echo "Choose windows or linux." >&2; exit 2 ;;
esac
test -f "$runtime/release" && test -d "$runtime/legal" || exit 2
case "$3" in
    /*) dest=$3 ;;
    *) dest=$PWD/$3 ;;
esac
cd "$(dirname "$0")/.."
jar=target/wultra-authenticator.jar
libdir=target/lib
test -f "$jar" || { echo "Build the desktop module with Maven first." >&2; exit 1; }
sh packaging/verify-runtime.sh "$libdir"
temp=$(mktemp -d target/portable.XXXXXXXX)
trap 'rm -rf "$temp"' EXIT
cp="$jar:$libdir/*"
javac -proc:none --release 21 -encoding UTF-8 -cp "$cp" -d "$temp" \
    packaging/BrandingTool.java packaging/ExportIcon.java
run_tool() { java -Djava.awt.headless=true -cp "$temp:$cp" "$@"; }
run_tool BrandingTool --metadata "$temp"
run_tool com.wultra.authenticator.ui.ExportIcon --png "$temp/wultra-authenticator.png"
run_tool BrandingTool --assets "$temp"
# Stage only in a new directory so an earlier runtime cannot leak into the installer.
mkdir -p "$(dirname "$dest")"
mkdir "$dest"
dest=$(cd "$dest" && pwd)
mkdir "$dest/app" "$dest/examples"
cp -R "$jar" "$libdir" "$dest/app/"
cp -R "$runtime" "$dest/runtime"
mkdir "$dest/licenses"
cp ../LICENSE.txt packaging/runtime-libraries.tsv packaging/notices/*.txt packaging/notices/*.md "$dest/licenses/"
cp examples/authenticator.json "$dest/examples/"
if [ -f "$temp/browser-link.html" ]; then cp "$temp/browser-link.html" "$dest/examples/"; fi
# Keep checksum paths relative to the installed application, independent of the Maven build.
(
    cd "$dest"
    if command -v shasum >/dev/null 2>&1; then
        shasum -a 256 app/lib/*.jar app/wultra-authenticator.jar > jars.sha256
        shasum -a 256 -c jars.sha256 >/dev/null
    else
        sha256sum app/lib/*.jar app/wultra-authenticator.jar > jars.sha256
        sha256sum -c jars.sha256 >/dev/null
    fi
)
if [ "$platform" = windows ]; then
    scheme=$(cat "$temp/link-scheme")
    if [ "$(cat "$temp/links-enabled")" != true ]; then scheme=; fi
    run_tool com.wultra.authenticator.ui.ExportIcon --ico "$dest/app.ico"
    mkdir -p "$dest/launcher"
    cp packaging/windows/*.c packaging/windows/*.h packaging/windows/launcher.* \
        packaging/windows/build.sh packaging/windows/package.py "$dest/launcher/"
    if [ -n "${NSISDIR:-}" ] && [ -f "$NSISDIR/COPYING" ]; then
        cp "$NSISDIR/COPYING" "$dest/licenses/NSIS-COPYING.txt"
    fi
    cp "$temp/package-id" "$temp/publisher" "$dest/launcher/"
    run_tool BrandingTool --name > "$dest/launcher/display-name"
    printf '%s' "$scheme" > "$dest/launcher/link-scheme"
    ./packaging/windows/build.sh "$dest"
else
    ./packaging/linux/stage.sh "$dest" "$dest/app"
fi
echo "Created $dest"
