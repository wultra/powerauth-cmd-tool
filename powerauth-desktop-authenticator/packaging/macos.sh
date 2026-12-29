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

# Build an internal app image using the current Mac and JDK. No signing identity is selected.
# TODO(review): Sign the final bundle with Developer ID and notarize it in the distribution pipeline.
set -eu
cd "$(dirname "$0")/.."
browser_links=false
if [ "${1:-}" = --browser-links ]; then
    shift
    browser_links=true
fi
if [ "$#" -gt 1 ]; then
    echo "Usage: $0 [--browser-links] [app-directory]" >&2
    exit 2
fi
input=${1:-target}
test -f "$input/wultra-authenticator.jar" && test -d "$input/lib" || { echo "Build the client first."; exit 1; }
mkdir -p target
temp=$(mktemp -d target/package.XXXXXXXX)
trap 'rm -rf "$temp"' EXIT
mkdir -p "$temp/input"
cp "$input/wultra-authenticator.jar" "$temp/input"
cp -R "$input/lib" "$temp/input"
mkdir "$temp/input/licenses"
cp ../LICENSE.txt packaging/runtime-libraries.tsv packaging/notices/*.txt packaging/notices/*.md "$temp/input/licenses/"
sh packaging/verify-runtime.sh "$temp/input/lib"
cp="$temp/input/wultra-authenticator.jar:$temp/input/lib/*"
javac -proc:none --release 21 -encoding UTF-8 -cp "$cp" -d "$temp" packaging/ExportIcon.java packaging/BrandingTool.java
name=$(java -Djava.awt.headless=true -cp "$temp:$cp" BrandingTool --name)
test -n "$name"
java -Djava.awt.headless=true -cp "$temp:$cp" BrandingTool --metadata "$temp"
# jpackage requires a positive build number, even when the desktop release starts with zero.
version=$(/usr/bin/unzip -p "$temp/input/wultra-authenticator.jar" META-INF/MANIFEST.MF |
    tr -d '\r' | sed -nE 's/^Implementation-Version: ([0-9]+\.[0-9]+\.[0-9]+)$/\1/p')
test -n "$version" || { echo "Missing desktop version in application manifest."; exit 1; }
identifier=$(cat "$temp/package-id")
publisher=$(cat "$temp/publisher")
scheme=$(cat "$temp/link-scheme")
if [ "$browser_links" = true ] && [ "$(cat "$temp/links-enabled")" != true ]; then
    echo "This distribution disables browser links or has no configured scheme or domains." >&2
    exit 2
fi
if [ "${MAC_PACKAGE_IDENTIFIER:-$identifier}" != "$identifier" ] || [ "${MAC_VENDOR:-$publisher}" != "$publisher" ]; then
    echo "Configure packageId and publisher in distribution.json before building the JAR." >&2
    exit 2
fi
java -Djava.awt.headless=true -cp "$temp:$cp" com.wultra.authenticator.ui.ExportIcon "$temp/mark.icns"
# Stage the entire image before changing its contents and renewing the ad hoc signature.
test ! -e "target/$name.app" || { echo "Move target/$name.app aside before rebuilding." >&2; exit 1; }
destination="$temp/output"
bridge=libWultraNotifications.dylib
xcrun clang -dynamiclib -fobjc-arc -mmacosx-version-min=11.0 -arch arm64 -arch x86_64 \
    -framework Foundation -framework UserNotifications -install_name "@rpath/$bridge" \
    "-DAUTHENTICATOR_PACKAGE_ID=\"$identifier\"" packaging/Notifications.m -o "$temp/$bridge"
/usr/bin/codesign --force --sign - "$temp/$bridge"
set --
if [ "$browser_links" = true ]; then
    set -- --java-options '-Dwultra.browserLinks=true'
fi
jpackage --type app-image --input "$temp/input" --name "$name" --dest "$destination" "$@" \
    --main-jar wultra-authenticator.jar --main-class com.wultra.authenticator.Authenticator \
    --app-version "${MAC_BUILD_NUMBER:-1}" --vendor "$publisher" --mac-package-identifier "$identifier" \
    --icon "$temp/mark.icns" --add-modules java.desktop,java.net.http,java.naming,java.management,java.security.jgss,java.sql,java.instrument,jdk.crypto.ec,jdk.unsupported,jdk.localedata,jdk.security.auth,jdk.charsets,jdk.zipfs

bundle="$destination/$name.app"
mkdir -p "$bundle/Contents/Frameworks"
mv "$temp/$bridge" "$bundle/Contents/Frameworks/"
plist="$bundle/Contents/Info.plist"
/usr/bin/plutil -replace CFBundleShortVersionString -string "$version" "$plist"
if [ "$browser_links" = true ] && [ -n "$scheme" ]; then
    /usr/libexec/PlistBuddy \
        -c 'Add :CFBundleURLTypes array' \
        -c 'Add :CFBundleURLTypes:0 dict' \
        -c "Add :CFBundleURLTypes:0:CFBundleURLName string $identifier.operation" \
        -c 'Add :CFBundleURLTypes:0:CFBundleTypeRole string Viewer' \
        -c 'Add :CFBundleURLTypes:0:CFBundleURLSchemes array' \
        -c "Add :CFBundleURLTypes:0:CFBundleURLSchemes:0 string $scheme" "$plist"
    /usr/bin/plutil -lint "$plist"
fi
/usr/bin/codesign --force --sign - "$bundle"
/usr/bin/codesign --verify --strict "$bundle"
mv "$bundle" target/
