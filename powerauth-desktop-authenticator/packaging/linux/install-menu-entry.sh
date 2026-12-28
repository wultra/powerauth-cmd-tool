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

# Optional registration in the current user's desktop session. The app stays here.
set -eu
fail() { echo "$1" >&2; exit 1; }
[[ $# == 0 || ( $# == 1 && $1 == --uninstall ) ]] || fail "Usage: $0 [--uninstall]"
root=$(dirname -- "$(readlink -f -- "$0")")
# Desktop Exec has its own field codes and quoting rules. Reject ambiguous paths.
case "$root" in
    *[[:cntrl:]]*|*'\'*|*'"'*|*'%'*|*'$'*|*'`'*)
        fail "Use a simple folder name for the menu shortcut. Spaces are supported." ;;
esac
id=$(<"$root/launcher/package-id")
scheme=$(<"$root/launcher/link-scheme")
name=$(<"$root/launcher/display-name")
[[ $id =~ ^[a-z][a-z0-9.-]*\.[a-z0-9.-]+$ && $name != *[[:cntrl:]]* && -n $name ]] || fail "Invalid application identity."
[[ -z $scheme || $scheme =~ ^[a-z][a-z0-9]*([.-][a-z0-9]+)+$ ]] || fail "Invalid link scheme."
data=${XDG_DATA_HOME:-}
config=${XDG_CONFIG_HOME:-}
[[ $data == /* ]] || data="$HOME/.local/share"
[[ $config == /* ]] || config="$HOME/.config"
dest="$data/applications"
entry="$dest/$id.desktop"
mime="x-scheme-handler/$scheme"
temp=
trap 'if [[ -n $temp ]]; then rm -f -- "$temp"; fi' EXIT

refresh_cache() {
    if command -v update-desktop-database >/dev/null; then
        update-desktop-database "$dest" || echo "Refresh your desktop session to update the menu." >&2
    fi
}

# xdg-mime has no unset command. Remove only this desktop ID from this scheme's
# per-user lists, preserving other defaults, handlers and the user's file mode.
remove_association() {
    local file=$1
    [[ -f $file && ! -L $file ]] || return 0
    grep -Fq "$mime=" "$file" || return 0
    temp=$(mktemp "$file.XXXXXXXX")
    cp -p -- "$file" "$temp"
    awk -v key="$mime=" -v app="$id.desktop" '
        /^\[/ { section = ($0 ~ /^\[(Default Applications|Added Associations|Removed Associations)\]/) }
        section && index($0, key) == 1 {
            n = split(substr($0, length(key)+1), ids, ";")
            remaining = ""; found = 0
            for (i=1; i<=n; i++) {
                if (ids[i] == app) found = 1
                else if (ids[i] != "") remaining = remaining ids[i] ";"
            }
            if (found) {
                if (remaining != "") print key remaining
                next
            }
        }
        { print }
    ' "$file" > "$temp"
    if cmp -s "$file" "$temp"; then rm -f -- "$temp"; else mv -f -- "$temp" "$file"; fi
    temp=
}

[[ ! -L $entry ]] || fail "Refusing to replace a desktop entry symlink."
if [[ ${1:-} == --uninstall ]]; then
    [[ -e $entry ]] || exit 0
    grep -Fxq "X-Wultra-Authenticator-Root=$root" "$entry" || fail "This shortcut belongs to another installation."
    if [[ -n $scheme ]]; then
        for dir in "$config" "$dest"; do
            for file in "$dir/mimeapps.list" "$dir/"*-mimeapps.list "$dir/defaults.list"; do
                remove_association "$file"
            done
        done
    fi
    rm -- "$entry"
    refresh_cache
    printf 'Removed %s\n' "$entry"
    exit 0
fi

[[ -x $root/wultra-authenticator && -r $root/wultra-authenticator.png ]] || fail "Incomplete application folder."
if [[ -e $entry ]]; then
    # Recognize Wultra shortcuts created before browser links were supported.
    if grep -q '^X-Wultra-Authenticator-Root=' "$entry"; then
        grep -Fxq "X-Wultra-Authenticator-Scheme=$scheme" "$entry" || fail "Uninstall the old scheme first."
    elif [[ $id != com.wultra.authenticator ]] || ! grep -Fxq 'StartupWMClass=com-wultra-authenticator-Authenticator' "$entry" ||
            ! grep -Eq '^Exec="[^"]*/wultra-authenticator"$' "$entry"; then
        fail "A different application already uses $entry."
    fi
fi
exec_line="\"$root/wultra-authenticator\""
if [[ -n $scheme ]]; then
    command -v xdg-mime >/dev/null || fail "Install xdg-utils to register desktop links."
    current=$(xdg-mime query default "$mime") || fail "Cannot query desktop link handlers."
    [[ -z $current || $current == "$id.desktop" ]] || fail "Another application handles $scheme links. Change your desktop defaults first."
    exec_line+=" --desktop %u"
fi
mkdir -p "$dest"
temp=$(mktemp "$dest/.$id.XXXXXXXX")
cat > "$temp" <<DESKTOP
[Desktop Entry]
Type=Application
Name=$name
Exec=$exec_line
Icon=$root/wultra-authenticator.png
StartupWMClass=com-wultra-authenticator-Authenticator
Terminal=false
Categories=Utility;Security;
X-Wultra-Authenticator-Root=$root
X-Wultra-Authenticator-Scheme=$scheme
DESKTOP
if [[ -n $scheme ]]; then printf 'MimeType=%s;\n' "$mime" >> "$temp"; fi
chmod 644 "$temp"
mv -f -- "$temp" "$entry"
temp=
refresh_cache
if [[ -n $scheme ]]; then
    xdg-mime default "$id.desktop" "$mime" || fail "The menu entry was installed but link registration failed."
    [[ $(xdg-mime query default "$mime") == "$id.desktop" ]] || fail "Select $name as the default application for $scheme links."
fi
printf 'Installed %s\n' "$entry"
