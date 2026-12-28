#!/usr/bin/env python3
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

"""Build a Linux x64 package from the fresh output of portable.sh linux."""
import argparse
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import zipfile


HERE = Path(__file__).resolve().parent
DEPENDENCIES = {
    'deb': ['libc6', 'libx11-6', 'libxext6', 'libxi6', 'libxrender1', 'libxtst6',
            'libfontconfig1', 'libfreetype6', 'libstdc++6', 'zlib1g', 'libsecret-tools', 'libnotify-bin'],
    'rpm': ['glibc', 'libX11', 'libXext', 'libXi', 'libXrender', 'libXtst',
            'fontconfig', 'freetype', 'libstdc++', 'zlib', '/usr/bin/secret-tool', '/usr/bin/notify-send'],
}


def desktop_entry(name, prefix, scheme):
    # The desktop supplies at most one URI. No shell is involved in expanding %u.
    command = f'{prefix}/wultra-authenticator'
    if scheme:
        if not re.fullmatch(r'[a-z][a-z0-9]{0,30}(?:[.-][a-z0-9]+)+', scheme) or len(scheme) > 64:
            raise ValueError('Invalid packaged link scheme')
        command += ' --desktop %u'
    entry = f"""[Desktop Entry]
Type=Application
Name={name}
Exec={command}
Icon={prefix}/wultra-authenticator.png
StartupWMClass=com-wultra-authenticator-Authenticator
Terminal=false
Categories=Utility;Security;
"""
    if scheme:
        entry += f'MimeType=x-scheme-handler/{scheme};\n'
    return entry


def payload(stage, dest, links):
    # Omit the portable per-user installer and any files added outside the build.
    files = ['wultra-authenticator', 'wultra-authenticator.png', 'jars.sha256',
             'launcher/package-id', 'launcher/display-name', 'launcher/link-scheme',
             'examples/authenticator.json', 'app/wultra-authenticator.jar']
    if links:
        files.append('examples/browser-link.html')
    for item in files:
        (dest / item).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(stage / item, dest / item)
    for folder in ('runtime', 'licenses', 'app/lib'):
        shutil.copytree(stage / folder, dest / folder, symlinks=True,
                        ignore=shutil.ignore_patterns('._*', '.DS_Store'))
    notice = stage / 'THIRD-PARTY.md'
    shutil.copy(notice if notice.exists() else HERE.parent.parent / 'THIRD-PARTY.md', dest)
    # Packages must remain readable regardless of the packager's umask. Keep
    # relative JRE license links, but never include a link escaping the payload.
    dest.chmod(0o755)
    for path in dest.rglob('*'):
        if path.is_symlink():
            if os.path.isabs(os.readlink(path)) or dest not in path.resolve(strict=True).parents:
                raise ValueError(f'Unexpected symlink: {path}')
        elif path.is_dir() or path.stat().st_mode & 0o111:
            path.chmod(0o755)
        else:
            path.chmod(0o644)


def build(stage, output):
    kind = output.suffix[1:]
    if kind not in DEPENDENCIES or output.exists():
        raise ValueError('Choose a new .deb or .rpm output path')
    release = (stage / 'runtime/release').read_text(encoding='utf-8').splitlines()
    if 'OS_ARCH="x86_64"' not in release or 'OS_NAME="Linux"' not in release:
        raise ValueError('The package requires a Linux x86_64 runtime')
    for exe in ('runtime/bin/java', 'runtime/lib/jspawnhelper', 'wultra-authenticator'):
        if not os.access(stage / exe, os.X_OK):
            raise ValueError(f'Missing executable {exe}')

    # stage.sh gets the effective scheme and identity from the packaged JAR.
    launcher = stage / 'launcher'
    app_id = (launcher / 'package-id').read_text(encoding='utf-8')
    name = (launcher / 'display-name').read_text(encoding='utf-8')
    scheme = (launcher / 'link-scheme').read_text(encoding='utf-8')
    if '.' not in app_id or not re.fullmatch(r'[a-z][a-z0-9]*(?:[.-][a-z0-9]+)+', app_id):
        raise ValueError('Invalid packaged application ID')
    with zipfile.ZipFile(stage / 'app/wultra-authenticator.jar') as jar:
        manifest = jar.read('META-INF/MANIFEST.MF').decode('utf-8')
        publisher = json.loads(jar.read('distribution.json')).get('publisher', 'Wultra')
    if not all(s and s.isprintable() and '$' not in s and '\\' not in s for s in (name, publisher)):
        raise ValueError('Invalid display name or publisher')
    version = re.search(r'^Implementation-Version: (\d+\.\d+\.\d+)\r?$', manifest, re.M)
    if not version:
        raise ValueError('Missing release version in application manifest')

    package = 'wultra-authenticator' if app_id == 'com.wultra.authenticator' else app_id
    prefix = f'/opt/{package}'
    with tempfile.TemporaryDirectory() as temp:
        workspace = Path(temp).resolve()
        desktop = workspace / 'launcher.desktop'
        desktop.write_text(desktop_entry(name, prefix, scheme), encoding='utf-8')
        desktop.chmod(0o644)
        payload(stage, workspace / 'payload', bool(scheme))
        shutil.copy(HERE / 'refresh-desktop.sh', workspace)
        config = {
            'name': package, 'arch': 'amd64', 'platform': 'linux',
            'version': version.group(1), 'release': '1',
            'section': 'utils', 'priority': 'optional', 'license': 'Apache-2.0',
            'vendor': publisher, 'maintainer': publisher,
            'description': f'{name} for desktop authentication and transaction approval',
            'depends': ['bash', 'coreutils', 'desktop-file-utils'] + DEPENDENCIES[kind],
            'recommends': ['tpm2-tools'],
            'contents': [
                {'src': 'payload', 'dst': prefix, 'type': 'tree'},
                {'src': 'launcher.desktop', 'dst': f'/usr/share/applications/{app_id}.desktop'},
                {'src': f'{prefix}/wultra-authenticator', 'dst': f'/usr/bin/{package}',
                 'type': 'symlink', 'file_info': {'mode': 0o777}},
            ],
            'scripts': {'postinstall': 'refresh-desktop.sh', 'postremove': 'refresh-desktop.sh'},
        }
        (workspace / 'nfpm.json').write_text(json.dumps(config), encoding='utf-8')
        subprocess.run(['nfpm', 'package', '-f', 'nfpm.json', '-p', kind, '-t', str(output)],
                       cwd=workspace, check=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', type=Path)
    parser.add_argument('output', type=Path)
    args = parser.parse_args()
    build(args.stage.resolve(), args.output.absolute())
