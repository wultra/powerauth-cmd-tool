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

# Copy only named assets. A branding directory can contain other customer material.
set -eu
source_dir=$1
dest=$2/branding
test -f "$source_dir/branding.json" || { echo "Expected branding.json in the branding directory." >&2; exit 2; }
mkdir -p "$dest"
for asset in branding.json app-icon.png logo-light.png logo-dark.png strings_en.properties strings_cs.properties \
        support.properties support_en.properties support_cs.properties; do
    file="$source_dir/$asset"
    if [ -e "$file" ]; then
        test -f "$file" && test -r "$file" || { echo "Unreadable branding asset $asset." >&2; exit 2; }
        cp "$file" "$dest/$asset"
    fi
done
