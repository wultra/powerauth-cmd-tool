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

"""Verify the locally built NSIS/zlib setup against a staged Windows folder. Never run setup."""
import argparse
import hashlib
import re
import shutil
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib
from xml.etree import ElementTree
from zipfile import ZipFile


def require(test, error):
    if not test:
        raise SystemExit(error)


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def inspect_launcher(stage):
    """Check the compiled PE metadata independently of the resource generator."""
    def field(name):
        return (stage / 'launcher' / name).read_text(encoding='utf-8')

    package = field('package-id')
    filename = 'Wultra Authenticator.exe' if package == 'com.wultra.authenticator' else package + '.exe'
    launcher = stage / filename
    require(list(stage.glob('*.exe')) == [launcher], 'Wrong or duplicate launcher filename')
    binary = launcher.read_bytes()
    with ZipFile(stage / 'app/wultra-authenticator.jar') as jar:
        manifest = jar.read('META-INF/MANIFEST.MF').decode('utf-8')
    version = re.search(r'^Implementation-Version: (\d+\.\d+\.\d+)\r?$', manifest, re.M)[1]
    product = field('display-name')
    xml = binary[binary.index(b'<assembly xmlns='):binary.index(b'</assembly>') + len(b'</assembly>')]
    assembly = ElementTree.fromstring(xml)
    identity = assembly.find('{*}assemblyIdentity')
    require(identity.get('name') == package, 'Wrong manifest package ID')
    require(identity.get('version') == version + '.0', 'Wrong manifest version')
    require(assembly.findtext('{*}description') == product, 'Wrong manifest description')

    # VERSIONINFO stores a pair of DWORDs for both the file and product version.
    major, minor, patch = map(int, version.split('.'))
    words = (major << 16 | minor, patch << 16)
    fixed = struct.pack('<6I', 0xFEEF04BD, 0x10000, *words, *words)
    require(fixed in binary, 'Wrong numeric launcher version')
    for key, value in [('CompanyName', field('publisher')), ('FileDescription', product),
                       ('ProductName', product), ('OriginalFilename', filename),
                       ('FileVersion', version), ('ProductVersion', version)]:
        label = (key + '\0').encode('utf-16le')
        start = (binary.index(label) + len(label) + 3) & ~3  # Align the string value to a DWORD.
        require(binary.startswith((value + '\0').encode('utf-16le'), start), f'Wrong launcher {key}')
    for action in ('Register', 'Unregister'):
        script = stage / (action + ' browser links.cmd')
        require(script.exists() == bool(field('link-scheme')), 'Incorrect portable link settings')
        if script.exists():
            command = f'"%~dp0{filename}" --{action.lower()}-links'
            require(command in script.read_text(encoding='ascii').splitlines(), 'Wrong portable link command')
    if field('link-scheme'):
        require(('URL:' + product + '\0').encode('utf-16le') in binary, 'Wrong protocol description')
    return launcher


def check_customer_launcher(stage, root):
    """Catch hard-coded defaults even when the real installer uses the standard brand."""
    (root / 'app').mkdir(parents=True)
    (root / 'launcher').mkdir()
    shutil.copyfile(stage / 'app.ico', root / 'app.ico')
    with ZipFile(root / 'app/wultra-authenticator.jar', 'w') as archive:
        archive.writestr('META-INF/MANIFEST.MF', 'Implementation-Version: 12.34.56\r\n')
    for name, value in [('display-name', 'Žába & 銀行'), ('publisher', "O'Bank & Co, a.s."),
                        ('package-id', 'com.example.bank'), ('link-scheme', 'example-bank')]:
        (root / 'launcher' / name).write_text(value, encoding='utf-8')
    subprocess.run([str(Path(__file__).resolve().with_name('build.sh')), str(root)], check=True)
    inspect_launcher(root)


def inspect_setup(setup, stage, expected, executable):
    # p7zip 17 omits WriteUninstaller. Check the non-solid NSIS blocks directly too.
    data = setup.read_bytes()
    signature = b'\xef\xbe\xad\xdeNullsoftInst'
    offset = data.index(signature) - 4
    require(data[:2] == b'MZ' and offset % 512 == 0, 'Invalid Windows installer')
    def length(pos):
        return struct.unpack_from('<I', data, pos)[0]
    def block(pos):
        size = length(pos)
        start = pos + 4
        end = start + (size & 0x7fffffff)
        raw = data[start:end]
        return (zlib.decompress(raw, -15) if size >> 31 else raw), end
    end = offset + length(offset + 24) - 4
    require(zlib.crc32(memoryview(data)[512:end]) == length(end), 'NSIS CRC mismatch')
    header, pos = block(offset + 28)
    require(len(header) == length(offset + 20), 'Invalid setup header')
    while pos < end:
        blob, pos = block(pos)
        if blob[4:20] == signature and blob[0] & 1:
            break
    else:
        raise SystemExit('Missing embedded uninstaller')
    data = blob
    unheader, _ = block(28)
    require(len(unheader) == length(20) and length(24) == len(data), 'Invalid uninstall header')
    def contains(buf, text):
        return text.encode('utf-16le') in buf
    launcher = executable.read_bytes()
    scheme = (stage / 'launcher/link-scheme').read_text().strip()
    package = (stage / 'launcher/package-id').read_text().strip()
    links = bool(scheme)
    require(links == (stage / 'Register browser links.cmd').exists(), 'Inconsistent staging metadata')
    for buf in [header, unheader]:
        require(contains(buf, 'Uninstall.exe'), 'Missing uninstaller program reference')
        require(contains(buf, 'Uninstall\\' + package), 'Missing uninstall registration')
        for path in expected:
            require(contains(buf, '\\' + path.as_posix().replace('/', '\\')), f'Missing removal entry: {path}')
    require(contains(header, '--install-links') == links, 'Wrong browser registration mode')
    require(contains(unheader, 'AuthenticatorPath') == links, 'Wrong browser unregistration mode')
    if links:
        for text in ['AuthenticatorPath', 'Software\\Classes\\' + scheme, 'shell\\open\\command']:
            require(contains(unheader, text) and contains(launcher, text), f'Missing ownership check for {text}')
        # Clang may split the registration command across literals and instructions.
        # link_test.c checks the complete string returned by registrationCommand.
        require(contains(launcher, '--install-links'), 'Missing launcher registration mode')
        require(contains(unheader, executable.name + '" --open-link "%1"'), 'Wrong command')
    return links


def verify(setup, stage):
    launcher = inspect_launcher(stage)
    imports = subprocess.check_output(
        ['llvm-readobj', '--coff-imports', str(launcher)], text=True)
    dlls = {line.strip().split(': ', 1)[1].lower()
            for line in imports.splitlines() if line.strip().startswith('Name: ')}
    require('Format: COFF-x86-64' in imports, 'Expected a Windows x64 launcher')
    expected_dlls = {'kernel32.dll', 'user32.dll'}
    # With no URL scheme Clang eliminates registry access and shell notifications.
    if (stage / 'launcher/link-scheme').read_text().strip():
        expected_dlls.update({'advapi32.dll', 'shell32.dll'})
    require(dlls == expected_dlls, f'Unexpected launcher imports: {sorted(dlls)}')
    expected = {p.relative_to(stage) for folder in ['runtime', 'app', 'licenses', 'examples']
                for p in (stage / folder).rglob('*') if p.is_file()}
    expected.update(map(Path, [launcher.name, 'app.ico', 'jars.sha256']))
    if (stage / 'THIRD-PARTY.md').is_file():
        expected.add(Path('THIRD-PARTY.md'))
    links = inspect_setup(setup, stage, expected, launcher)
    with tempfile.TemporaryDirectory() as temp:
        check_customer_launcher(stage, Path(temp) / 'Customer launcher')
        test = Path(temp) / 'link-test'
        subprocess.run(['clang', '-std=c17', str(Path(__file__).with_name('link_test.c')), '-o', str(test)],
                       check=True)
        subprocess.run([str(test)], check=True)
        dest = Path(temp) / 'payload'
        subprocess.run(['7z', 'x', '-y', '-o' + str(dest), str(setup)], check=True,
                       stdout=subprocess.DEVNULL)
        actual = {p.relative_to(dest) for p in dest.rglob('*') if p.is_file()}
        actual = {p for p in actual if p.parts[0] != '$PLUGINSDIR' and p != Path('Uninstall.exe')}
        require(actual == expected, f'Missing: {expected - actual}\nUnexpected: {actual - expected}')
        for path in sorted(expected):
            require(digest(dest / path) == digest(stage / path), f'Payload mismatch: {path}')
        for line in (dest / 'jars.sha256').read_text().splitlines():
            sha, filename = line.split('  ')
            require(Path(filename) in actual and digest(dest / filename) == sha, f'Mismatch: {filename}')
        print(f'NSIS CRC, embedded uninstall header and browser link mode ({links}) checked.')
        print(f'All {len(actual)} files identical to staged Windows app including '
              f'{sum(p.parts[0]=="runtime" for p in actual)} runtime files. Jar hashes verified.')

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('setup', type=Path)
    parser.add_argument('stage', type=Path)
    args = parser.parse_args()
    verify(args.setup.resolve(), args.stage.resolve())
