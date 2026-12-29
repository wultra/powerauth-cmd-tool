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

"""Generate Windows launcher resources and build the current-user NSIS installer."""
import argparse
import re
import subprocess
import tempfile
from pathlib import Path
from unicodedata import category
from xml.sax.saxutils import escape
from zipfile import ZipFile


def metadata(stage):
    """Read the same identity for the native executable and installer."""
    def field(name):
        return (stage / "launcher" / name).read_text(encoding="utf-8")

    def label(name, punctuation):
        # Match the Java validators, including combining marks. Quotes, backslashes,
        # dollar signs and newlines must never enter a C, RC or NSIS string literal.
        value = field(name)
        if not 1 <= len(value) <= 100 or not value[0].isalnum() or any(
                category(c)[0] not in "LMN" and c not in punctuation for c in value):
            raise ValueError(f"Unsupported Windows {name}")
        return value

    with ZipFile(stage / "app/wultra-authenticator.jar") as archive:
        manifest = archive.read("META-INF/MANIFEST.MF").decode("utf-8")
    match = re.search(r"^Implementation-Version: ([0-9]+\.[0-9]+\.[0-9]+)\r?$", manifest, re.M)
    if not match or any(int(part) > 65535 for part in match[1].split(".")):
        raise ValueError("Expected a three-part Windows version with 16-bit components")
    package = field("package-id")
    if not re.fullmatch(r"[a-z][a-z0-9]*(?:[.-][a-z0-9]+)+", package) or len(package) > 64:
        raise ValueError("Invalid Windows package ID")
    result = {
        "VERSION": match[1],
        "PRODUCT": label("display-name", " ._&'()-"),
        "VENDOR": label("publisher", " ._&'(),-"),
        "PACKAGE": package,
        # Keep the original Wultra path. A customer ID is stable across display name
        # changes and contains only ASCII characters safe for the portable .cmd files.
        "LAUNCHER": "Wultra Authenticator.exe" if package == "com.wultra.authenticator" else package + ".exe",
    }
    scheme = field("link-scheme")
    if scheme:
        if len(scheme) > 64 or not re.fullmatch(r"[a-z][a-z0-9]{0,30}(?:[.-][a-z0-9]+)+", scheme):
            raise ValueError("Invalid Windows link scheme")
        result["SCHEME"] = scheme
    return result


def launcher_resources(stage, output):
    """Render the checked build metadata directly into files, without shell interpolation."""
    values = metadata(stage)
    source = Path(__file__).resolve().parent
    template = (source / "launcher.manifest").read_text(encoding="utf-8")
    manifest = template.format(**{key: escape(value) for key, value in values.items()})
    (output / "launcher.manifest").write_text(manifest, encoding="utf-8")
    template = (source / "launcher.rc").read_text(encoding="utf-8")
    words = values["VERSION"].replace(".", ",") + ",0"
    (output / "launcher.rc").write_text(template.format(VERSION_WORDS=words, **values), encoding="utf-8")
    (output / "identity.h").write_text(
        f'#define TITLE L"{values["PRODUCT"]}"\n'
        f'#define LINK_SCHEME L"{values.get("SCHEME", "")}"\n', encoding="utf-8")
    return values["LAUNCHER"]


def payload(stage, launcher):
    # A single manifest drives installation, rollback and removal. Never glob during uninstall.
    paths = [Path(launcher), Path("app.ico"), Path("jars.sha256")]
    if (stage / "THIRD-PARTY.md").is_file():
        paths.append(Path("THIRD-PARTY.md"))
    for directory in ("app", "licenses", "runtime", "examples"):
        for item in (stage / directory).rglob("*"):
            if item.is_symlink():
                raise ValueError(f"Unexpected Windows symlink: {item}")
            if item.is_file():
                paths.append(item.relative_to(stage))
    for path in paths:
        if not (stage / path).is_file() or not re.fullmatch(r"[\w ./()+,@-]+", path.as_posix()):
            raise ValueError(f"Missing or unsupported Windows payload file: {path}")
    for required in ("runtime/bin/java.exe", "runtime/bin/javaw.exe", "runtime/bin/server/jvm.dll",
                     "app/wultra-authenticator.jar", "examples/authenticator.json"):
        if Path(required) not in paths:
            raise ValueError(f"Missing {required}")
    return sorted(paths)


def instructions(stage):
    defines = metadata(stage)
    files = payload(stage, defines["LAUNCHER"])
    if ("SCHEME" in defines) != (stage / "Register browser links.cmd").is_file():
        raise ValueError("Inconsistent launcher and browser link settings")
    defines["SIZE_KB"] = str(sum(((stage / p).stat().st_size + 1023) // 1024 for p in files))
    for key, value in defines.items():
        yield f'!define {key} "{value}"'
    yield "!macro InstallFiles"
    current = None
    for path in files:
        if current != path.parent:
            current = path.parent
            suffix = "" if current == Path(".") else "\\" + current.as_posix().replace("/", "\\")
            yield f'  SetOutPath "$INSTDIR{suffix}"'
        yield f'  File "{path.as_posix()}"'
    yield "!macroend"
    yield "!macro RemoveFiles"
    for path in files:
        yield '  Delete "$INSTDIR\\' + path.as_posix().replace("/", "\\") + '"'
    yield "!macroend"
    yield "!macro RemoveFolders"
    directories = {d for p in files for d in p.parents if d != Path(".")}
    for path in sorted(directories, reverse=True):
        yield '  RMDir "$INSTDIR\\' + path.as_posix().replace("/", "\\") + '"'
    yield "!macroend"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launcher", action="store_true", help="Render launcher build inputs only")
    parser.add_argument("stage", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage, output = args.stage.resolve(), args.output.resolve()
    if args.launcher:
        print(launcher_resources(stage, output))
        return
    if output.suffix.lower() != ".exe" or output.exists() or stage in output.parents:
        parser.error("Provide a new .exe path outside the staged files")
    output.parent.mkdir(exist_ok=True, parents=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        directory = Path(temp)
        (directory / "payload.nsh").write_text("\n".join(instructions(stage)) + "\n", encoding="utf-8-sig")
        script = Path(__file__).resolve().with_name("setup.nsi")
        subprocess.run(["makensis", "-WX", "-NOCD", "-V3", f"-DWORK={directory}", str(script)],
                       cwd=stage, check=True)
        (directory / "Authenticator.exe").rename(output)


if __name__ == "__main__":
    main()
