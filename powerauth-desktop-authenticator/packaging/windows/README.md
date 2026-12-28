# Windows x64 setup

Run **Wultra-Authenticator-0.1.30-Windows-x64.exe** as the intended Windows user. It installs Wultra Authenticator under `%LOCALAPPDATA%\Programs\com.wultra.authenticator`, creates a Start menu shortcut and registers the browser link for the current account. The application includes its Java runtime. This test installer and launcher are unsigned.

Close earlier copies first. If you registered the portable release, double-click **Unregister browser links.cmd** in its folder before installing. The installer will stop if another application already has the scheme. Use **Settings → Apps → Installed apps → Wultra Authenticator → Uninstall** to remove an installed version before reinstalling.

Uninstallation checks both the launcher path and the open command before deleting the registration. The cleanup list includes only packaged files. Keep personal files, including your deployment profile, outside the installation directory. The activation and user preferences live separately. To revoke an active registration, choose **Remove activation** in the application before uninstalling.

## Build and verify

Use a POSIX build host with Maven, JDK 21, Clang, LLVM (`llvm-rc` and `lld-link`), Python 3.11 or later and NSIS 3.13 (`makensis`). Installer verification also uses `llvm-readobj` and `7z` on the build host. Use fresh staging and output paths. The executable contains a Unicode NSIS bootstrapper with an x64 launcher and x64 runtime. The launcher targets the Microsoft x64 ABI and calls Windows system libraries directly. It needs no Windows SDK, C runtime or MinGW installation.

The launcher declares only the Win32 interfaces it calls in [win32.h](win32.h). When adding a Windows API, review the ABI declarations and import list in [build.sh](build.sh) together. The installer check verifies the architecture and exact imported DLL set. See [runtime dependency review](../../REVIEW.md#review-runtime-dependencies) for the separate JNA native library.

Start in the CMD Tool repository root. Replace `/path/to/windows-x64-jre` with the directory of a Windows x64 Java 21 desktop runtime. Maven builds the library and desktop client together. Run the packaging commands from the module directory. Set `NSISDIR` to the NSIS directory containing `COPYING` before staging to include its license in the installer.

```sh
mvn -pl powerauth-desktop-authenticator -am clean verify
cd powerauth-desktop-authenticator
./packaging/portable.sh windows /path/to/windows-x64-jre target/windows
python3 packaging/windows/package.py target/windows target/Wultra-Authenticator-0.1.30-Windows-x64.exe
python3 packaging/windows/test-package.py target/Wultra-Authenticator-0.1.30-Windows-x64.exe target/windows
```

The staging script reads `target/wultra-authenticator.jar` and `target/lib`. The default build uses `examples/wultra`. For [customer branding](../../BRANDING.md#build-and-package), use the customer Maven command in place of the default build and adjust the installer filename. The installer uses the staged package ID, publisher, display name and effective URL scheme. The native launcher uses the same identity and desktop version as the installer. The default package retains `Wultra Authenticator.exe` for existing shortcuts and protocol registrations. Customer launchers use `<packageId>.exe`, for example `com.example.bank.key.exe`. This name stays the same when the display name changes. A build with disabled browser links omits registration and removal. The per-user portable scripts are excluded from the installed application.

The binary check reads the NSIS headers and verifies the unsigned installer CRC, embedded uninstaller, removal lists, scheme settings and all payload hashes. It also checks the executable manifest, version fields and a sample customer build with Unicode text. Run it before signing. The native launcher uses the same registration code for portable and installed copies. The setup command suppresses the portable registration dialog.

## Native checks on a clean Windows desktop

1. Install as a standard user. Confirm the Start menu entry and **Installed apps** listing. Test the installer with `/S` separately to check silent deployment.
2. Run `reg query HKCU\Software\Classes\wultra-authenticator /s`. Check the quoted application path, the literal argument `--open-link "%1"` and the empty `URL Protocol` value. The installer leaves system-wide handlers and browser permissions alone.
3. Choose a trusted deployment profile. Use `examples\browser-link.html` in the installed folder to test with a pending operation. Test while the app is open and closed, with a different fresh OTP for each attempt.
4. Close the app and uninstall. Verify the shortcut, installed program and handler are gone. Reinstall and open the same profile to confirm the activation remains accessible.
5. In a separate disposable account, check that a pre-existing portable handler prevents setup. If a different application takes ownership after installation, uninstall must preserve the newer handler.
