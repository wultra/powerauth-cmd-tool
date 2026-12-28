#!/bin/bash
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

# Exercise real nFPM packages in a disposable tree. No system files are written.
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
base=$(pwd)
cd "$tmp"
export COPYFILE_DISABLE=1
stage="$tmp/Linux staging"
mkdir -p "$stage"/{launcher,runtime/bin,runtime/lib,runtime/legal,examples,app/lib,licenses}
cp "$base/wultra-authenticator" "$base/install-menu-entry.sh" "$stage/"
touch "$stage"/{jars.sha256,examples/authenticator.json,examples/browser-link.html,wultra-authenticator.png}
printf 'OS_ARCH="x86_64"\nOS_NAME="Linux"\n' > "$stage/runtime/release"
touch "$stage/runtime/bin/java" "$stage/runtime/lib/jspawnhelper"
chmod 755 "$stage/runtime/bin/java" "$stage/runtime/lib/jspawnhelper"
# Choose an unrelated fixture version so a hard-coded product version fails the checks.
version=12.34.56
python3 - "$stage" "$version" <<'PY'
import sys, zipfile
with zipfile.ZipFile(sys.argv[1] + '/app/wultra-authenticator.jar', 'w') as archive:
    archive.writestr('META-INF/MANIFEST.MF', f'Implementation-Version: {sys.argv[2]}\r\n')
    archive.writestr('distribution.json', '{"publisher":"Example"}')
PY
id=com.example.bank
name='Banka Žába'
printf '%s' "$id" > "$stage/launcher/package-id"
printf '%s' "$name" > "$stage/launcher/display-name"

for scheme in example-bank ''; do
    printf '%s' "$scheme" > "$stage/launcher/link-scheme"
    out="${scheme:-disabled}"
    for ext in deb rpm; do
        pkg="$out.$ext"
        root=$pkg.root
        mkdir "$root"
        python3 "$base/package.py" "$stage" "$pkg"
        if [[ $ext == deb ]]; then
            bsdtar -xOf "$pkg" data.tar.gz | bsdtar -xf - -C "$root"
            mkdir "$root/control"
            bsdtar -xOf "$pkg" control.tar.gz | bsdtar -xf - -C "$root/control"
            grep -Fxq "Package: $id" "$root/control/control"
            grep -Fxq "Version: $version-1" "$root/control/control"
            grep -Fxq 'Architecture: amd64' "$root/control/control"
            for hook in postinst postrm; do
                cmp "$root/control/$hook" "$base/refresh-desktop.sh"
                [[ -x "$root/control/$hook" ]]
            done
        else
            bsdtar -xf "$pkg" -C "$root"
            python3 - "$pkg" "$base/refresh-desktop.sh" "$version" <<'PY'
from pathlib import Path
import sys
# The RPM header contains the version string and both scriptlets.
rpm = Path(sys.argv[1]).read_bytes()
assert b'\0' + sys.argv[3].encode('ascii') + b'\0' in rpm
assert rpm.count(Path(sys.argv[2]).read_bytes()) == 2
PY
        fi
        app="$root/opt/$id"
        entry="$root/usr/share/applications/$id.desktop"
        [[ -x "$app/wultra-authenticator" && -x "$app/runtime/bin/java" ]]
        [[ -L "$root/usr/bin/$id" && ! -e "$app/install-menu-entry.sh" ]]
        grep -Fxq "Name=$name" "$entry"
        if [[ -n $scheme ]]; then
            grep -Fxq "Exec=/opt/$id/wultra-authenticator --desktop %u" "$entry"
            grep -Fxq "MimeType=x-scheme-handler/$scheme;" "$entry"
            [[ -f "$app/examples/browser-link.html" ]]
        else
            grep -Fxq "Exec=/opt/$id/wultra-authenticator" "$entry"
            if grep -Eq '^MimeType=|%u' "$entry"; then exit 1; fi
            [[ ! -e "$app/examples/browser-link.html" ]]
        fi
    done
done
# A broken metadata file must never add a system-wide HTTPS association.
printf 'https' > "$stage/launcher/link-scheme"
if python3 "$base/package.py" "$stage" invalid.deb 2>/dev/null; then exit 1; fi
[[ ! -e invalid.deb ]]
echo 'DEB and RPM packages verified with browser links enabled and disabled.'
