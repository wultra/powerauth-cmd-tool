# Linux desktop installers

The DEB and RPM packages include Java for glibc x86-64 desktops. Use X11 or XWayland. The package manager owns the launcher, desktop entry, custom protocol registration and application files. The install and removal hooks refresh the system desktop MIME cache without changing any user's defaults or activation data.

## Install

Close any running copy. If you previously registered the portable version, run `./install-menu-entry.sh --uninstall` from that folder as your regular user first. A per-user desktop entry takes precedence over a system entry with the same filename.

Run the command for your system from the download directory. Substitute the exact filename of your package.

```sh
# Debian or Ubuntu
sudo apt install ./Wultra-Authenticator-Linux-amd64.deb

# Fedora
sudo dnf install ./Wultra-Authenticator-Linux-x86_64.rpm
```

Open **Wultra Authenticator** from the desktop menu or run `wultra-authenticator` as your regular user. Choose your usual deployment profile. Use the same user account to access an existing registration. For storage requirements see [Linux desktop](../../Activation-Data-Storage.md#linux-desktop).

## Test and remove

1. Check `xdg-mime query default x-scheme-handler/wultra-authenticator`. On a clean desktop with automatic selection the result should be `com.wultra.authenticator.desktop`. A user preference can override the system association, or the desktop can ask which application to use.
2. Open `/opt/wultra-authenticator/examples/browser-link.html` in a browser. Test a valid pending operation with the app running and again with it closed. Use a fresh code each time. Check that approvals still require a PIN and that any warnings appear.
3. Quit the app. Remove it with `sudo apt remove wultra-authenticator` or `sudo dnf remove wultra-authenticator`. Confirm that `/usr/share/applications/com.wultra.authenticator.desktop` is gone and the browser no longer targets this installation. A registration created separately by another installation belongs to that installation.
4. To revoke a registration, use **Remove activation** in the app before uninstalling. Removing packages alone leaves user data intact.

## Build and check

Use Maven, JDK 21, Python 3 and [nFPM](https://github.com/goreleaser/nfpm/releases/tag/v2.49.2) 2.49.2 on PATH. The archive checks also need `bsdtar` (libarchive). These commands work on macOS and Linux. Start in the CMD Tool repository root and replace `/path/to/linux-jre` with the directory of a Linux x64 Java 21 desktop runtime. Run the packaging commands from the module directory.

```sh
mvn -pl powerauth-desktop-authenticator -am clean verify
cd powerauth-desktop-authenticator
./packaging/portable.sh linux /path/to/linux-jre target/linux
python3 packaging/linux/package.py target/linux target/Wultra-Authenticator-Linux-amd64.deb
python3 packaging/linux/package.py target/linux target/Wultra-Authenticator-Linux-x86_64.rpm
./packaging/linux/test.sh
./packaging/linux/test-package.sh
```

The staging script reads `target/wultra-authenticator.jar` and `target/lib`. The default build uses `examples/wultra`. For [customer branding](../../BRANDING.md#build-and-package), use the customer Maven command in place of the default build and adjust both package filenames.

Use a fresh staging directory and output paths. The package version comes from the JAR manifest. The distribution controls the publisher, app ID and effective scheme. Custom app IDs become the package name and installation directory under `/opt`. Builds with browser links disabled or only HTTPS domains receive an ordinary menu entry. The packages are unsigned. The tests inspect package contents and exercise the portable launcher in isolation. Run the install and removal checks on each target desktop before deployment.
