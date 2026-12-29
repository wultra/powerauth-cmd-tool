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

# Stage the portable Linux launcher and customer metadata alongside app/ and runtime/.
# Use the actual packaged JAR for identity, artwork and feature switches.
set -eu
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ] || [ -z "$1" ]; then
    echo "Usage: $0 destination [app-directory]" >&2
    exit 2
fi
mkdir -p "$1"
dest=$(cd "$1" && pwd)
app=target
if [ -n "${2:-}" ]; then
    app=$(cd "$2" && pwd)
fi
cd "$(dirname "$0")/../.."
sh packaging/verify-runtime.sh "$app/lib"
mkdir -p target
temp=$(mktemp -d target/linux.XXXXXXXX)
trap 'rm -rf "$temp"' EXIT
cp="$app/wultra-authenticator.jar:$app/lib/*"
javac -proc:none --release 21 -encoding UTF-8 -cp "$cp" -d "$temp" \
    packaging/BrandingTool.java packaging/ExportIcon.java
run_tool() { java -Djava.awt.headless=true -cp "$temp:$cp" "$@"; }
run_tool BrandingTool --metadata "$temp"
run_tool BrandingTool --name > "$temp/display-name"
# A disabled build or a distribution with only verified HTTPS domains has no Linux handler.
if [ "$(cat "$temp/links-enabled")" != true ]; then
    : > "$temp/link-scheme"
fi
run_tool com.wultra.authenticator.ui.ExportIcon --png "$temp/wultra-authenticator.png"
mkdir -p "$dest/launcher"
cp "$temp/display-name" "$temp/package-id" "$temp/link-scheme" "$dest/launcher/"
cp "$temp/wultra-authenticator.png" packaging/linux/wultra-authenticator packaging/linux/install-menu-entry.sh "$dest/"
chmod 755 "$dest/wultra-authenticator" "$dest/install-menu-entry.sh"
