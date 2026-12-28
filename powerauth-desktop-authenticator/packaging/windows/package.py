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

"""Build the current-user NSIS installer from a freshly staged Windows folder."""
import argparse
import re
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile


def metadata(stage):
    def field(name, pattern):
        value = (stage / "launcher" / name).read_text(encoding="utf-8")
        if not re.fullmatch(pattern, value):
            raise ValueError(f"Unsupported Windows installer {name}")
        return value

    with ZipFile(stage / "app/wultra-authenticator.jar") as archive:
        manifest = archive.read("META-INF/MANIFEST.MF").decode("utf-8")
    version = re.search(r"^Implementation-Version: (\d+\.\d+\.\d+)\r?$", manifest, re.M)[1]
    result = {
        "VERSION": version,
        "PRODUCT": field("display-name", r"[\w .&'()-]{1,100}"),
        "VENDOR": field("publisher", r"[\w .,&'()-]{1,100}"),
        "PACKAGE": field("package-id", r"[a-zA-Z0-9][a-zA-Z0-9.-]{1,127}"),
    }
    scheme = field("link-scheme", r"(?:[a-z][a-z0-9.-]{1,63})?")
    if bool(scheme) != (stage / "Register browser links.cmd").is_file():
        raise ValueError("Inconsistent launcher and browser link settings")
    if scheme:
        result["SCHEME"] = scheme
    return result


def payload(stage):
    # A single manifest drives installation, rollback and removal. Never glob during uninstall.
    paths = [Path("Wultra Authenticator.exe"), Path("app.ico"), Path("jars.sha256")]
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
    files = payload(stage)
    defines = metadata(stage)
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
    parser.add_argument("stage", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    stage, output = args.stage.resolve(), args.output.resolve()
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
