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

# Linux launcher smoke tests. No real Java process, browser or desktop registration.
set -eu
cd "$(dirname "$0")"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
tmp=$(cd "$tmp" && pwd -P)
export HOME="$tmp/home" XDG_DATA_HOME="$tmp/test data" XDG_CONFIG_HOME="$tmp/config"
export PATH="$tmp/bin:$PATH" record="$tmp/record"
app="$tmp/Application Žába"
mkdir -p "$HOME" "$XDG_CONFIG_HOME" "$tmp/bin" "$app/launcher" "$app/runtime/bin" "$app/app"
cp wultra-authenticator install-menu-entry.sh "$app/"
touch "$app/app/wultra-authenticator.jar" "$app/wultra-authenticator.png"
cat > "$tmp/bin/xdg-mime" <<'STUB'
#!/bin/bash
set -eu
file="$XDG_CONFIG_HOME/mimeapps.list"
case "$1" in
    query)
        [[ $2 == default ]]
        if [[ -f $file ]]; then
            awk -F '[=;]' -v k="$3" '$1 == k {print $2; exit}' "$file"
        fi ;;
    default) printf '[Default Applications]\n%s=%s;\n' "$3" "$2" >> "$file" ;;
    *) exit 1 ;;
esac
STUB
printf '#!/bin/sh\nexit 0\n' > "$tmp/bin/update-desktop-database"
cat > "$app/runtime/bin/java" <<'STUB'
#!/bin/bash
set -eu
printf '%s\n' "$@" > "$record"
if [[ ${4:-} == --browser-link-stdin ]]; then
    [[ $# == 4 && -p /dev/stdin ]]
    cat > "$record.stdin"
fi
STUB
chmod +x "$app/runtime/bin/java" "$tmp/bin/"*
launch="$app/wultra-authenticator"
install="$app/install-menu-entry.sh"
scheme=wultra-authenticator
mime=x-scheme-handler/$scheme
id=com.wultra.authenticator.desktop
entry="$XDG_DATA_HOME/applications/$id"
defaults="$XDG_CONFIG_HOME/mimeapps.list"
printf 'Wultra Authenticator' > "$app/launcher/display-name"
printf '%s' "$scheme" > "$app/launcher/link-scheme"
printf '%s' "${id%.desktop}" > "$app/launcher/package-id"

"$install"
grep -Fxq "Exec=\"$launch\" --desktop %u" "$entry"
grep -Fxq "MimeType=$mime;" "$entry"
[[ $(xdg-mime query default "$mime") == "$id" ]]
"$launch" --desktop
[[ $(wc -l < "$record") == 3 ]]
"$launch" --config "$tmp/Example profile.json" --debug
grep -Fxq "$tmp/Example profile.json" "$record"
grep -Fxq -- '--debug' "$record"

for query in 'oid=Abc.~_-8&potp=00012345' 'potp=123456&oid=login'; do
    uri="$scheme://operation?$query"
    "$launch" --desktop "$uri"
    [[ $(cat "$record.stdin") == "$uri" ]]
    grep -Fxq -- '--browser-link-stdin' "$record"
    ! grep -Fq 'potp' "$record" || exit 1
done
reject() {
    rm -f "$record"
    if "$launch" "$@" > "$tmp/log" 2>&1; then echo 'Accepted unsafe launch' >&2; exit 1; fi
    [[ ! -e $record && ! -s $tmp/log ]]
}
reject --desktop --debug
reject --desktop "$uri" --debug
reject --desktop "other-bank://operation?$query"
reject --desktop "$uri"$'\r'
reject --desktop "$uri"$'\n'
reject --desktop "$uri$(printf '%01024d' 1)"
reject --desktop "$uri;echo"
reject --desktop "$uri ž"
reject --browser-link-stdin
reject "$uri"

# A second app in a different folder must not remove our registered launcher.
cp -R "$app" "$tmp/other"
if "$tmp/other/install-menu-entry.sh" --uninstall 2>/dev/null; then exit 1; fi
[[ -r $entry ]]
printf '[Default Applications]\n%s=other.desktop;%s;backup.desktop;\ntext/plain=editor.desktop;\n' "$mime" "$id" > "$defaults"
if "$install" 2>/dev/null; then exit 1; fi
"$install" --uninstall
[[ ! -e $entry ]]
grep -Fxq "$mime=other.desktop;backup.desktop;" "$defaults"
grep -Fxq 'text/plain=editor.desktop;' "$defaults"
if "$install" 2>/dev/null; then exit 1; fi
[[ ! -e $entry ]]
printf 'unrelated\n' > "$entry"
if "$install" 2>/dev/null; then exit 1; fi
grep -Fxq unrelated "$entry"

# A customer distribution has its own identity, and builds can omit links.
printf 'com.example.bank' > "$app/launcher/package-id"
printf 'Example Bank' > "$app/launcher/display-name"
printf 'example-bank' > "$app/launcher/link-scheme"
"$install"
grep -Fxq 'Name=Example Bank' "$XDG_DATA_HOME/applications/com.example.bank.desktop"
"$launch" --desktop "example-bank://operation?$query"
reject --desktop "$uri"
"$install" --uninstall
: > "$app/launcher/link-scheme"
"$install"
if grep -q '^MimeType=' "$XDG_DATA_HOME/applications/com.example.bank.desktop"; then exit 1; fi
"$launch"
grep -Fxq -- '-Dwultra.browserLinks=false' "$record"
reject --desktop "example-bank://operation?$query"
"$install" --uninstall
echo 'Linux launcher, URI pipe and desktop association checks passed.'
