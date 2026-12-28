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

# Build the independent, local-only Swing preview with an OpenJDK 21 or later toolchain.
set -eu
usage() { echo "Usage: $0 [--branding <directory>] [--distribution <JSON file>]" >&2; exit 2; }
branding=
distribution=
while [ "$#" -gt 0 ]; do
    [ "$#" -ge 2 ] && [ -n "$2" ] || usage
    case "$2" in /*) file=$2 ;; *) file=$PWD/$2 ;; esac
    case "$1" in
        --branding) [ -z "$branding" ] || usage; branding=$file ;;
        --distribution) [ -z "$distribution" ] || usage; distribution=$file ;;
        *) usage ;;
    esac
    shift 2
done
cd "$(dirname "$0")/.."
src=src/main/java/com/wultra/authenticator
mkdir -p target
tmp=$(mktemp -d target/preview.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
classes="$tmp/classes"
mkdir "$classes"
jarfile=target/wultra-authenticator-preview.jar
javac --release 21 -encoding UTF-8 -proc:none -classpath "$classes" -d "$classes" \
    "$src"/branding/*.java "$src"/core/*.java "$src"/diagnostics/BuildFeatures.java "$src"/diagnostics/Diagnostics.java "$src"/ui/*.java preview/Preview.java
mkdir -p "$classes/META-INF"
cp LICENSE.txt NOTICE.txt "$classes/META-INF/"
cp -R src/main/resources/i18n "$classes/"
if [ -n "$branding" ] || [ -n "$distribution" ]; then
    libdir=target/lib
    sh packaging/verify-runtime.sh "$libdir"
    mkdir -p "$classes/branding"
    if [ -n "$branding" ]; then sh packaging/copy-branding.sh "$branding" "$classes"; fi
    # Reuse the production parser at build time. The preview JAR stays JDK-only.
    mkdir "$tmp/tools"
    cp "${distribution:-src/main/resources/distribution.json}" "$tmp/tools/distribution.json"
    javac --release 21 -encoding UTF-8 -proc:none -cp "$classes:$libdir/*" -d "$tmp/tools" \
        "$src"/powerauth/Config.java "$src"/powerauth/DistributionConfig.java packaging/BrandingTool.java
    java -Djava.awt.headless=true -cp "$tmp/tools:$classes:$libdir/*" BrandingTool --preview "$classes/branding/preview.properties"
    rm -f "$classes/branding/branding.json"
fi
jar --create --file "$jarfile" --main-class com.wultra.authenticator.ui.Preview -C "$classes" .
java -Djava.awt.headless=true -jar "$jarfile"
printf 'Created %s\n' "$jarfile"
