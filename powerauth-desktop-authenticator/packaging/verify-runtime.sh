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

# Enforce the reviewed runtime before invoking build tools or shipping the native application.
set -eu
export LC_ALL=C
lib=${1:-target/lib}
inventory=packaging/runtime-libraries.tsv
resolved=target/wultra-classpath.txt
fail() { echo "$*" >&2; exit 1; }

test -d "$lib" && test -s "$resolved" || fail "Build the desktop module with Maven first."
awk -F '\t' '
    NR == 1 { next }
    NF != 3 || seen[$1]++ || $1 !~ /^[A-Za-z0-9._+-]+\.jar$/ { exit 1 }
    $1 ~ /^(powerauth-java-(cmd-lib|crypto|http)|powerauth-restful-model|rest-(client|model)-base)-[0-9]/ {
        if ($2 != "Wultra (first-party)" || $3 != "Maven") exit 1
        next
    }
    length($3) != 64 || $3 ~ /[^0-9a-f]/ { exit 1 }
    $1 ~ /^(logback-(classic|core)|jakarta\.annotation-api)-[0-9]/ {
        if ($2 != "EPL-2.0") exit 1
        next
    }
    $2 ~ /^(Apache-2\.0|MIT|MIT-0)$/ { next }
    { exit 1 }
' "$inventory" || fail "Invalid entry or unapproved license in $inventory."

expected=$(awk -F '\t' 'NR>1 {print $1}' "$inventory" | sort)
actual=$(cd "$lib" && find . ! -name . -print | sed 's|^./||' | sort)
[ "$expected" = "$actual" ] && [ -z "$(find "$lib" ! -type f ! -type d -print)" ] ||
    fail "Runtime libraries differ from $inventory. Clean the build and review dependency changes."

# First-party snapshots can change without a version bump. Match the exact files Maven used.
# The CMD library must have been built from the sibling module in this checkout.
awk -F '\t' '$3 == "Maven" {print $1}' "$inventory" | while IFS= read -r name; do
    case "$name" in
        powerauth-java-cmd-lib-*) source="../powerauth-java-cmd-lib/target/$name" ;;
        *) source=$(tr '|' '\n' < "$resolved" | awk -F / -v jar="$name" '$NF == jar {print}') ;;
    esac
    [ -f "$source" ] && cmp -s "$source" "$lib/$name" ||
        fail "Maven input mismatch for $name. Rebuild with -am clean verify."
done

approved=$(awk -F '\t' 'NR>1 && $3 != "Maven" {print $3 "  " $1}' "$inventory")
cd "$lib"
if command -v shasum >/dev/null 2>&1; then
    printf '%s\n' "$approved" | shasum -a 256 -c - >/dev/null
else
    printf '%s\n' "$approved" | sha256sum -c - >/dev/null
fi
