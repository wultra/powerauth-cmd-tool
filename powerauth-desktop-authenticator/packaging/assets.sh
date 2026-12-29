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

# Export native icons and customer examples from the already built JAR, without a profile or server.
set -eu
cd "$(dirname "$0")/.."
input=${1:-target}
sh packaging/verify-runtime.sh "$input/lib"
mkdir -p target
temp=$(mktemp -d target/assets.XXXXXXXX)
trap 'rm -rf "$temp"' EXIT
cp="$input/wultra-authenticator.jar:$input/lib/*"
javac -proc:none --release 21 -encoding UTF-8 -cp "$cp" -d "$temp" packaging/BrandingTool.java packaging/ExportIcon.java
run_tool() { java -Djava.awt.headless=true -cp "$temp:$cp" "$@"; }
out="$temp/artwork"
mkdir "$out"
run_tool com.wultra.authenticator.ui.ExportIcon --png "$out/wultra-authenticator.png"
run_tool com.wultra.authenticator.ui.ExportIcon --ico "$out/app.ico"
run_tool com.wultra.authenticator.ui.ExportIcon "$out/app.icns"
run_tool BrandingTool --assets "$out"
run_tool BrandingTool --metadata "$temp"
identifier=$(cat "$temp/package-id")
dest=target/branding
if [ "$identifier" != com.wultra.authenticator ]; then dest="$dest-$identifier"; fi
mkdir -p "$dest"
# Drop only generated link artifacts when the next build disables the corresponding link type.
for name in apple-app-site-association associated-domains.entitlements browser-link.html; do
    if [ ! -e "$out/$name" ]; then rm -f "$dest/$name"; fi
done
cp "$out"/* "$dest/"
echo "Exported customer assets to $dest/"
