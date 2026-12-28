# Wultra Desktop Authenticator

This Wultra Desktop Authenticator is a Swing application that uses the [CMD library](../powerauth-java-cmd-lib). It supports PowerAuth 4, activation by code, pending operations, approval with knowledge factor (including PIN/password change) and rejection with a provided rejection reason.

## Quick start

Run these commands from the **powerauth-cmd-tool repository root** with JDK 21 and Maven 3.9. The `desktop` profile activates automatically on JDK 21 and later. The CLI and library retain their Java 17 target.

```sh
mvn -pl powerauth-desktop-authenticator -am clean verify
cd powerauth-desktop-authenticator
java -jar target/wultra-authenticator.jar
```

The `-am` option builds the parent and sibling library in the same Maven invocation. The default application opens a deployment profile chooser. Use a valid profile supplied by your administrator. The [example](examples/authenticator.json) has placeholder credentials. For a demo with no server, [run the preview](#try-it-offline).

The remaining commands run from **this module directory** unless they explicitly mention the repository root. See [Build and verify](#build-and-verify) if Maven cannot resolve a Wultra snapshot. Use test deployments until the [release checks](#before-production-deployment) are complete.

The application source is available under the [Apache License 2.0](../LICENSE.txt).

## Install on Windows or Linux

Both installers include a Java 21 runtime and add the browser handler for the packaged URL scheme. Close earlier copies first. On an upgrade from a portable copy, undo its manual registration once using the instructions under [portable builds](#install-the-handler-once). Neither installer changes your activation or your saved profile. If you want to revoke a registration, use **Remove activation** in the app before uninstalling.

| Desktop | Installation | Removal |
| --- | --- | --- |
| [Windows x64](packaging/windows/README.md) | Run the .exe as the desktop user. Open Wultra Authenticator from Start. | Select Wultra Authenticator in **Settings → Apps → Installed apps** and choose **Uninstall**. |
| [Debian or Ubuntu x64](packaging/linux/README.md) | `sudo apt install ./Wultra-Authenticator-0.1.30-Linux-amd64.deb` | `sudo apt remove wultra-authenticator` |
| [Fedora x64](packaging/linux/README.md) | `sudo dnf install ./Wultra-Authenticator-0.1.30-Linux-x86_64.rpm` | `sudo dnf remove wultra-authenticator` |

On Linux the desktop menu entry also registers the URL scheme. Your desktop may ask you to select the application if multiple handlers are present. These packages preserve per-user browser and desktop preferences.

## Build Wultra Authenticator for macOS

After the Maven build, use JDK 21 and Xcode Command Line Tools on Apple silicon.

```sh
MAC_BUILD_NUMBER=130 ./packaging/macos.sh --browser-links
```

The script verifies the runtime libraries and creates `target/Wultra Authenticator.app` with its own runtime and an ad hoc signature for testing. Move a previous app aside before rebuilding. Omit `--browser-links` to leave the URL scheme unregistered.

The default [Wultra branding](examples/wultra) supplies English and Czech help text. The default profile enables **Remove activation**. A deployment can disable that feature with `features.removeActivation`.

## Package Windows and Linux

Build the client first using [Quick start](#quick-start). Extract a matching Java 21 desktop runtime for each target. Supply the root containing `bin`, `lib`, `legal` and `release`. The portable builds use Eclipse Temurin x64 for Windows and glibc Linux. The build host uses a POSIX shell and JDK 21. For Windows, put `clang`, `llvm-rc` and `lld-link` on PATH. The installer check also uses `llvm-readobj`.

```sh
./packaging/portable.sh windows /path/to/windows-jre target/windows
./packaging/portable.sh linux /path/to/linux-jre target/linux
```

Use a fresh destination directory. The scripts assemble a portable folder without installing, registering or contacting a server. They use the packaged branding and feature switches. Include the runtime and launcher notices with any test distribution. Use ZIP for Windows and tar.gz for Linux to preserve file permissions and runtime symlinks.

```sh
./packaging/linux/test.sh
cc -std=c17 packaging/windows/link_test.c -o target/link-test
./target/link-test
```

To turn these folders into native packages, use Python 3.11 or later with [NSIS](packaging/windows/README.md) and [nFPM](packaging/linux/README.md). See the platform guides for the packaging tests and tool versions.

```sh
python3 packaging/windows/package.py target/windows target/Wultra-Authenticator-0.1.30-Windows-x64.exe
python3 packaging/linux/package.py target/linux target/Wultra-Authenticator-0.1.30-Linux-amd64.deb
python3 packaging/linux/package.py target/linux target/Wultra-Authenticator-0.1.30-Linux-x86_64.rpm
```

Two Java integration tests run on Windows and Linux with local socket access. The remaining transport tests use anonymous pipes and simulated input.

## Configure a build

The source switch in [BuildFeatures.java](src/main/java/com/wultra/authenticator/diagnostics/BuildFeatures.java) controls access to diagnostics. Set `public static final boolean DEBUG_ENABLED = false;` and rebuild to disable the debug window, HTTP and plaintext capture, browser-link traces and terminal logging. This also rejects `--debug` and `--unmasked`. Neither a deployment profile nor a runtime property can turn diagnostics back on. With the switch set to `true`, diagnostics are available and start off.

To embed a deployment, place a complete PowerAuth 4 profile named `authenticator.json` in a private directory. Use an absolute path for the directory. Run this command from the **repository root**.

```sh
mvn -pl powerauth-desktop-authenticator -am clean verify -Dconfig.dir=/path/to/profile-directory
```

The tests validate the embedded profile locally. The standard build uses [authenticator.json](src/main/resources/authenticator.json). The supplied template opens the profile picker. A valid bundled profile skips the picker. In an unlocked build, `--config` overrides the embedded profile for that session. A build with `lockedProfile` set to `true` requires a valid bundled profile, disables the picker and rejects `--config`. Anyone with the JAR can read its bundled JSON. Keep PINs, activation codes and server credentials out of it.

## Brand a customer build

Start with the [example branding directory](examples/branding) and the [branding guide](BRANDING.md). Try it offline before adding any server information.

```sh
./preview/build.sh --branding examples/branding --distribution examples/distribution.json
java -jar target/wultra-authenticator-preview.jar
```

To build the illustrative customer configuration, start in the **repository root**. The example distribution locks profile selection, so supply a valid deployment in the private directory.

```sh
module="$PWD/powerauth-desktop-authenticator"
mvn -pl powerauth-desktop-authenticator -am clean verify \
    -Dbranding.dir="$module/examples/branding" \
    -Ddistribution.dir="$module/examples" \
    -Dconfig.dir=/path/to/profile-directory
cd "$module"
./packaging/assets.sh
```

Use the [distribution settings](BRANDING.md#distribution-settings) to configure build restrictions and storage isolation. Replace the illustrative contacts, domains and Apple team ID before distribution. Keep private profiles and customer artwork out of Git.

## Try it offline

Run the default preview with a POSIX shell and JDK 21 from this module. It needs no Maven build. Custom branding and distribution options require the Maven libraries in `target/lib`.

```sh
./preview/build.sh
java -jar target/wultra-authenticator-preview.jar
```

The preview opens with a payment and a login. Approve with **4826** or reject by choosing a reason. **Change PIN/password** updates the preview password for this session. To try setup, choose **Remove activation**, enter the current preview password, then select **Automatic commit** or **External commit** to fill a sample code. Enter a new test PIN or password twice, for example **7392**. The external example simulates a commit after five seconds and then asks for the password again. Restarting restores the sample data.

The preview uses the same Swing views and controller as the client. All sample state lives in memory. It has no PowerAuth or network dependencies. Use only sample credentials.

The client below shows two sample requests. The warning triangle beside the environment indicates [OS key protection](#storage-and-dependencies). It only appears in the client.

![Two pending operations, payment details and the OS protection warning](docs/operations.png)

## Appearance and password entry

By default, new PINs and passwords must contain at least four characters, excluding surrounding whitespace. You can use digits alone or choose a password. Setup and **Change PIN/password** check the new entry locally, even without a connection. They reject repeated characters or pairs, consecutive digits or letters in either direction and a short list of common PINs and passwords in English and Czech. For example, `1111`, `1212`, `1234`, `4321`, `2580`, `password` and `heslo123` are rejected.

In password mode, spaces remain part of the actual credential. Both entries must match exactly. These checks do not contact a server or consume an attempt. Activation and password changes still require a connection to complete. Existing credentials continue to work until changed.

Light mode highlights the selected operation in blue. Success and error messages float at the top of the window without moving the panels. Select **×** to dismiss a message early. During a connection failure, the header continues to show the offline state.

![An approval notice above the pending operations](docs/operation-toast.png)

Choose **Dark mode** or **Light mode** at the far right of the footer. The desktop client saves this choice in the current OS user’s Java preferences for the storage namespace. If no preference exists, the selected deployment’s `defaultAppearance` sets the initial theme. The preview keeps it for the current session. Switching modes retains your selection, form contents and review progress.

The main window and app dialogs set their backgrounds before the first paint. Windows and X11 request the selected title bar appearance as soon as the native window exists. System file pickers retain their own styling.

On macOS, the desktop client applies the saved theme to native title bars at launch. Switching modes updates the main window and dialogs together, including an open debug log. The app keeps the standard macOS title and window controls and leaves the system appearance alone. If the native bridge is unavailable, restart to apply the saved theme to title bars. The standalone preview only themes Swing content.

Windows requests dark window frames through DWM. Linux sends a theme hint to compatible local X11 or XWayland window managers. The desktop controls the result. All three builds request a native file chooser and fall back to Swing when unavailable. Choose a JSON profile or cancel to quit. If a selected profile is invalid, the app shows the error in the saved theme and lets you choose another file or cancel.

![Dark mode with example payment and login requests](docs/operations-dark.png)

Every PIN or password field has an eye button. Select it to reveal the entry, and select it again to hide it. Each field masks itself when focus leaves the control, when the field is disabled or cleared, or when the form closes. Visibility does not carry over to the next attempt.

## Run the client

Keep the application JAR and its adjacent `lib` directory together. Use a current patched Java 21 desktop installation on macOS, Windows or Linux. On Linux, check the [TPM and desktop keyring requirements](#linux-desktop) before registering.

```sh
java -jar target/wultra-authenticator.jar
java -jar target/wultra-authenticator.jar --config /path/to/your-profile.json
```

These commands assume an unlocked build. The first loads the embedded profile. The standard bundle ships a deliberately inactive template, so the app opens a file chooser. The second selects a full replacement for this launch. The app does not remember a manually selected profile across restarts. To make your deployment the default, embed it at build time as described below.

Only accept profiles from your deployment administrator. A profile controls the server URLs and trusted public keys. Verify the displayed hosts before entering an activation code. This build relies on managed distribution to establish trust in the profile. Keep codes, passwords, server credentials and private keys out of deployment profiles.

### Deployment profile

The [complete example](examples/authenticator.json) shows all supported settings. Replace the example URLs and `mobileSdkConfig` with values for your deployment. If the operations service shares the enrollment base URL, omit `operationsUrl`. Provision a dedicated desktop client on the server if your deployment separates client types. This client reports platform `java` and device information `Desktop`. The client does not configure the server.

| JSON field | Meaning | Default |
| --- | --- | --- |
| `enrollmentUrl` | HTTPS base including any context path, before `/pa/v4` | Required |
| `operationsUrl` | HTTPS base before `/api/auth/token/app` | Same as enrollment |
| `mobileSdkConfig` | Serialized SDK configuration with the matching P-384 and ML-DSA public keys | Required |
| `version` | Protocol version as a string | `4.0` only |
| `algorithm` | `EC_P384_ML_L5` for ML-DSA-87 or `EC_P384_ML_L3` for ML-DSA-65 | `EC_P384_ML_L5` |
| `applicationName` | Activation name sent to the server | Effective display name |
| `pendingSeconds` | Time between status checks waiting for external commit | 3 |
| `statusSeconds` | Time between status checks when awaiting confirmation | 30 |
| `operationsSeconds` | Time between operation polls on an active device | 3 |
| `blockedSeconds` | Time between checks for an unblock | 15 |
| `languages` | Ordered nonempty list of supported language codes, without duplicates | `["en", "cs"]` |
| `defaultLanguage` | Initial language tag from `languages` when no valid preference exists | First language |
| `defaultAppearance` | Initial theme when no preference exists, `light` or `dark` | `light` |
| `features` | Optional booleans `changePassword`, `removeActivation`, `notifications`, `badges` and `browserLinks` | All permitted by the build |
| `branding.displayName` | Product name in the desktop interface, 1–48 plain text characters | Packaged name |
| `branding.light` | Light theme color overrides by role, using `#RRGGBB` | Packaged light colors |
| `branding.dark` | Dark theme color overrides by role, using `#RRGGBB` | Packaged dark colors |
| `passwordPolicy.minLength` | Minimum length, an integer from 1 to 128. Passwords count Unicode code points excluding surrounding whitespace. | `4` |
| `passwordPolicy.maxLength` | Inclusive maximum, an integer at least as large as `minLength`. Counts all Unicode code points including surrounding whitespace. | No limit |
| `passwordPolicy.numericOnly` | Require digits `0–9` exclusively. Leading zeros are preserved. | `false` |
| `passwordPolicy.checkSimplePasswords` | Reject common PINs, common passwords and predictable patterns using the local checks. | `true` |

Intervals are integers from 1 to 3600 seconds. The parser rejects duplicate or unknown fields, invalid keys, unsupported versions and profiles larger than 64 KiB. URLs cannot contain credentials, query strings or fragments. Use a service exposing the PowerAuth 4 activation, temporary key and token APIs, plus Mobile Token list, authorize and cancel endpoints.

### Feature availability

The deployment’s `features` object can disable any function allowed by the build. Omitted flags default to `true`. A function disabled in [distribution.json](src/main/resources/distribution.json) stays off even when a profile requests it. Unknown keys and non-boolean flag values fail validation.

| Flag | Effect when disabled |
| --- | --- |
| `changePassword` | Hide the credential change action and reject attempts to invoke it. |
| `removeActivation` | Disable remote removal of an active registration. Local recovery on a blocked or removed registration remains available. |
| `notifications` | Skip native alert setup and delivery. |
| `badges` | Suppress the desktop icon count. The in-app pending count remains available. |
| `browserLinks` | Ignore browser links. Operations requiring proximity still require a valid proof. |

These flags cannot enable diagnostics or install a browser handler. An unlocked profile can be replaced, so set mandatory limits in the distribution file.

### Customer branding

The complete example shows every color in both themes. For a small change, include only the roles you want to override. The following fragment changes the app name and button color, and gives selected operations a green background in the light theme.

```json
{
  "branding": {
    "displayName": "Example Bank Key",
    "light": {
      "primary": "#006B58",
      "operationAccent": "#006451",
      "operationHighlight": "#DDF6ED"
    },
    "dark": {
      "primary": "#007A64",
      "accent": "#51E0BD"
    }
  }
}
```

The selected profile overrides the packaged brand one field at a time. Each theme has its own defaults. A missing role keeps its packaged value. An external deployment profile replaces the embedded deployment profile in full. For branding shared by every deployment, use the separate build-time branding directory. Remove the `branding` block from the full example to see the packaged brand unchanged.

The display name appears in the header, window title, debug window, browser handoff instructions, desktop alerts and labels of newly created OS credentials. The activation name sent to the server follows it unless `applicationName` is explicit. Changing the display name or colors preserves the registration. The installed app name, icon and profile picker come from the build. They stay the same when selecting another deployment. Distribute only trusted profiles. The host shown in the header comes from the actual endpoints.

### PIN and password policy

The `passwordPolicy` object and each of its fields are optional. Omitted values use the defaults above. For example, to require a PIN with exactly six digits and keep the simple PIN checks enabled, include this object in the deployment profile.

```json
{
  "passwordPolicy": {
    "minLength": 6,
    "maxLength": 6,
    "numericOnly": true,
    "checkSimplePasswords": true
  }
}
```

Omit `maxLength` to leave the length uncapped. The example file uses 4 to 64 characters. Set equal limits for a fixed length. If you supply only `maxLength`, it must be at least 4 because the default minimum applies. Both forms reject overlong entries without truncating them.

Disabling `checkSimplePasswords` still requires the configured length, any digits-only restriction and an exact match between the two entries. Use JSON booleans for switches and integers for lengths. The app rejects unknown fields, duplicates, nulls and invalid values.

The app enforces these rules offline during activation and when choosing a replacement PIN or password. A policy change preserves the registration and existing credential. Use trusted profiles. An external profile replaces the bundled profile in full, so include any required policy in each profile you distribute.

### Language and request headers

The footer dropdown displays the current language and lists each option in its own language, such as **English** and **Čeština**. Set `"languages": ["cs", "en"]` in the deployment profile for Czech first, or `"languages": ["cs"]` to fix the language and hide the switch. The app uses a saved language if it is allowed. Otherwise it uses `defaultLanguage` or the first entry. The app stores this choice separately from the activation, per storage namespace. Changing languages keeps the current device registration.

The app updates the interface immediately and refreshes the active inbox. It asks the server for translated content using `Accept-Language` and the same tag inside `User-Agent`. The app displays the transaction text, attributes and warnings supplied by the server verbatim. Their localization depends on server support. Protocol identifiers and diagnostic payloads remain unchanged.

A macOS request can look like this

```http
Accept-Language: cs
User-Agent: PowerAuthNetworking/2.0.0 (cs; unknown) com.wultra.authenticator/0.1.30 (Apple; macOS/27.2.1; MacBookPro18,1)
```

[ClientHeaders.java](src/main/java/com/wultra/authenticator/network/ClientHeaders.java) follows the [mobile header format](https://github.com/wultra/networking-apple/blob/develop/Sources/WultraPowerauthNetworking/WPNUserAgent.swift). The networking prefix is a compatibility label. The application identifier comes from `packageId` and the app version comes from the manifest. The connection type is `unknown`. The Mac model uses the hardware family identifier with a generic fallback. The header excludes user names, hostnames and serial numbers.

### Editing translations

The client and offline preview load the same UTF-8 resources. Edit [messages.properties](src/main/resources/i18n/messages.properties) for English and [messages_cs.properties](src/main/resources/i18n/messages_cs.properties) for Czech. Rebuild both JARs to include changes. The deployment profile selects among the languages bundled with the app.

- Use the same descriptive key in each file. Keep numbered `MessageFormat` arguments such as `{0}` and `{1}`. Translations may change their order. See `attempts.remaining` for language-specific plural forms.
- Add a language by registering its tag in [Language.java](src/main/java/com/wultra/authenticator/core/Language.java) and translating a copy of the English file named `messages_<tag>.properties`. Set `language.name` to the language’s own name. Include the tag in any profile with an explicit `languages` list.
- Run the [Maven build](#quick-start) and `./preview/build.sh`. [LocalizationTest](src/test/java/com/wultra/authenticator/ui/LocalizationTest.java) checks the resource files directly so that English fallback cannot hide a missing translation. Check the resulting labels in the preview.

## Same-computer browser links

All three packaged desktop apps can receive a custom link on the same computer. The standard scheme is `wultra-authenticator`. The app uses the operation ID and a short-lived proximity OTP. The link can select a matching pending operation. The user must still review any warnings and enter the PIN or password to approve it.

### Install the handler once

The [native Windows and Linux packages](#install-on-windows-or-linux) handle this automatically. The following instructions cover portable builds and the macOS app bundle.

Extract the complete package before starting. Keep the application folder in its final location. Open the app and choose a trusted deployment JSON profile. Use the same profile when returning to an existing activation on that device.

| Platform | Register | Remove |
| --- | --- | --- |
| Windows x64 | Double-click **Register browser links.cmd** in the extracted folder. It calls the launcher with `--register-links` for the current Windows user. | Double-click **Unregister browser links.cmd** before moving or deleting the folder. |
| Linux x64 | In the extracted folder run `./install-menu-entry.sh` as the signed-in desktop user. It creates a menu entry and sets the default for the custom scheme using `xdg-mime` from xdg-utils. | Run `./install-menu-entry.sh --uninstall` before moving or deleting the folder. |
| macOS on Apple silicon | Move the app to Applications and open it. The app bundle declares the scheme to macOS. | Quit and remove the app bundle when no longer needed. |

Keep only one handler for a scheme. If another installation owns it, unregister that installation first. Neither registration nor removal of a handler changes your activation. After registration, run **Wultra Authenticator.exe** on Windows or `./wultra-authenticator` on Linux. On Linux, see [desktop prerequisites](#linux-desktop).

The app accepts `wultra-authenticator://operation?oid=…&potp=…`. A deployment can disable browser links with `features.browserLinks`. A disabled build cannot be enabled by its profile. The offline preview and a bare JAR do not register handlers.

### How desktop delivery works

On macOS the system delivers an open event. On Windows and Linux a short-lived OS launcher receives the URI as an argument and hands it to Java through an anonymous pipe. The original process arguments can be visible to local process monitors or recording tools. The launcher omits the URI from Java arguments and the app never writes a handoff file containing the code. An unmasked debug log deliberately records incoming links.

The first portable instance owns a private local socket for the current user, package ID, storage namespace and scheme. A second launch delivers the link to it or raises its window. Choose another profile by closing the app first. If the app starts from a link, select the correct profile within the 30-second window or request another code. A disabled profile ignores the handoff. If local sockets or user access controls are unavailable, ordinary launch remains possible with a warning and proximity approval stays unavailable.

This release uses custom schemes on Windows and Linux. It never registers a handler for arbitrary HTTPS traffic. Configured associated domains require a separately signed macOS deployment and a verified domain.

### Try the handoff

1. Quit and remove older app copies so a previous handler cannot receive the link. Open **Wultra Authenticator** and choose your profile if prompted. If you already have a test activation for that profile, the client tries to reopen it. The operating system may ask you to unlock secure storage.
2. For operations with warnings, select **Review** in the app. You can finish reviewing before obtaining a fresh code. For diagnostics, open **Debug log** and enable both **Enable debug logging** and **Unmasked HTTP and plaintext** before opening the browser link.
3. Open [browser-link.html](examples/browser-link.html) locally in a browser on the same computer. Enter the **Operation ID** and **Proximity OTP** for the same pending test operation. Use a current 6–8 digit code from your authenticated test backend. Keep any leading zeros. Never enter your PIN or password on this page.
4. Choose **Open in Wultra Authenticator** and allow the browser to open the app. The page clears the OTP after the attempt and keeps the ID for a retry. **Clear** resets both fields. The page does not contact the server or store either value. The custom URL carries the code to the registered app.
5. The app refreshes the inbox and selects the matching eligible operation. Complete any warnings, verify the operation details, then choose **Approve** and enter the PIN or password in the app. **Reject** still uses a reason without a password or proximity code. If the link expires, obtain a fresh OTP.

To check only the handoff, enter `demo-operation-001` and `00123456`. With an active test profile, expect **No matching pending operation on this device.** Opening the link alone never submits a decision.

![A browser link selects a login request and starts a short review window](docs/browser-link.png)

### Read the deeplink trace

Each link has its own identifier beginning with `#L`. Look for the same identifier across the following entries. Only unmasked mode records these events. A fresh activation status and inbox lookup can produce intervening HTTP entries.

```text
#L1  DEEPLINK  RECEIVED  wultra-authenticator://operation?oid=test-payment&potp=00001234
#L1  DEEPLINK  PARSED  oid=test-payment
#L1  DEEPLINK  LOOKUP  Refreshing activation and pending operations
#L1  DEEPLINK  MATCHED  operationId=test-payment status=PENDING pendingCount=2 warnings=3 flipButtons=true
#L1  DEEPLINK  READY  reference=1 proximityStep=required expires=…  Awaiting user approval. OTP has not been verified.
```

- **RECEIVED** means the desktop handler received the URI. If missing, check that the installed app supports browser links, the browser's permission to open it and the debug settings at the time of receipt. Enabling logging later never recovers earlier events.
- **MATCHED** confirms the exact pending ID. **NO MATCH** means the fresh inbox contained no unexpired pending item with that ID. **BLOCKED** gives the local reason even after a successful match.
- **READY** means the client has a fresh code for review. Only the server can validate it during authorization. **CONSUMED** marks a user-initiated attempt, **APPROVING** precedes the signed request and **APPROVED** records a successful reply. Check the HTTP response for errors.
- **INVALID**, **IGNORED**, **FAILED** and **DISCARDED** distinguish malformed, duplicate or busy events, refresh failure, cancellation, expiry and replacement. **QUEUED** indicates that the profile chooser is still open.

### Review a payment with warnings

The app uses the current ordered `preApprovalScreens` list when a server also sends an older `preApprovalScreen` warning. It presents each supported warning in order in one modal dialog. The other app windows stay locked during review. Closing the dialog cancels the review without sending a decision. The main action positions and emphasis honor `flipButtons`. Each warning has its own controls, button order, orientation and countdown. For a slider, drag the handle to the right or focus it and hold the right arrow. A hotline button with `PHONE` and `REJECT` shows the number for manual dialing and asks you to confirm rejection. It does not place calls. Mobile image and icon names use local warning symbols and bullets.

A browser link can supply the final proximity code before or after your review. The app preserves any instructions supplied by the server. The review remains valid while the same unchanged operation stays selected and connected. If the code expires, open a fresh link for that operation. Switching operations or changing the payment or warnings clears the review. The final confirmation still requires a PIN or password.

![A modal warning with a countdown and a decline option, using synthetic data](docs/pre-approval.png)

### Enter a PIN or password

Approval, password changes and activation removal share one dialog layout. The field’s eye button reveals only that entry. The dialog and the header beside the environment show the remaining attempts from the verified activation status. The app shows “Attempts unavailable” when the active device supplies no count. The client never estimates the number from local failures.

The dialog clears all entries on submission. When the server permits another attempt, the dialog displays the failure once and the main window updates the remaining attempts. Cancelling leaves no pending error toast. If the server denies an approval, the app checks the status and operation again. The same dialog allows another attempt only while the device is active, the request remains unchanged and unexpired, and no known limit has been reached. For a linked approval, leave the dialog open and open a fresh link for the same operation before entering the PIN or password again. Each submission needs an explicit action. If the outcome is uncertain, check the operation status before attempting another approval.

![A failed approval with two attempts left, using synthetic data](docs/approval.png)

By default, **Change PIN/password** sits beside **Remove activation** in the pending operations panel. The deployment or build can hide either action independently. The badge at the right of the heading shows the count only when requests are pending. Enter your current PIN or password and the new one twice. **Save changes** becomes available when all fields are filled, the new value passes the local checks and both copies match exactly, including spaces.

The app checks the registration and uses the PowerAuth 4 CMD password change step. After an incorrect current password it checks the remaining attempts and keeps the dialog open if you can try again. A blocked or removed registration closes the dialog. If the result is uncertain, the client does not resubmit the change. Follow the on-screen recovery message.

![Inbox badge and password change dialog after a simulated denial](docs/password-change.png)

**Remove activation** sends a signed removal request with possession and knowledge. The dialog stays open during the request. After a confirmed authentication denial, it allows another attempt only after the client verifies that the same activation is still active and the server has not reported zero remaining attempts. The client clears local activation data only after it verifies the server's removal confirmation.

![Removal confirmation in dark mode](docs/remove.png)

### Web integration

Use the operation ID and `proximityOtp` from the web backend for the current authenticated browser session. Keep the OTP as a string, including leading zeros. Supply fresh values to the button when the user requests approval. Keep the code out of the web page's own URL, access logs, analytics and long-lived storage. Never put PowerAuth service credentials or a TOTP seed in JavaScript.

```html
<button id="open" type="button">Open in Wultra Authenticator</button>
```

```js
// Use openInWultraAuthenticator with validId and validOtp from examples/browser-link.html.
// currentOperation is the pending operation from your authenticated web application.
document.querySelector("#open").addEventListener("click", () => {
  openInWultraAuthenticator(currentOperation.operationId, currentOperation.proximityOtp);
});
```

With synthetic values, the resulting URL is

```text
wultra-authenticator://operation?oid=demo-operation-001&potp=00123456
```

The parser accepts exactly one `oid` and one `potp`, in either order. The ID is 1–512 ASCII letters, digits or `._~-`. The OTP is 6–8 ASCII digits. Extra parameters, usernames, ports, fragments, encoded delimiters and arbitrary paths are rejected. The link cannot select a profile, supply transaction details, launch a URL, authorize a request or redirect the app. A link received during startup waits for profile selection within its lifetime. Open links one at a time after the app is ready.

### Approval checks

- The operation must be active in the server inbox, displayable and eligible for possession plus knowledge. An explicit link can supply the OTP even if the template has no proximity step. A required proximity step needs a fresh proof. A link never skips warnings. Unsupported steps, actions, on-call detection or authentication policies keep approval disabled. See the [Mobile Token operations guide](https://developers.wultra.com/components/mtoken-sdk-android/4.0.x/documentation/Using-Operations-Service).
- The app holds one code in memory with a local 30-second limit from receipt. This limit cannot establish when the website obtained the code. The server independently validates the OTP. Request a fresh link if the operation or code expires.
- The controller rechecks the activation and operation before sending. A changed operation, replaced link, cancellation of the PIN dialog, failed refresh or completed attempt invalidates the corresponding proof. No automatic approval retries are made.
- The CMD authentication step signs the original operation ID and data together with `requestObject.proximityCheck`. Its fields are `otp`, `type` set to `DEEPLINK`, `timestampReceived` and `timestampSent`. The client estimates server time from the authenticated timestamp of the latest verified activation status response and local elapsed time. Each sample is usable once, for at most 30 seconds, and expires with the key. A missing or stale time sample prevents linked approval.
- The GUI never displays the OTP in the operation details. Unmasked logging exposes the OTP in the incoming link and the outgoing approval body. The log can retain it past expiry. Keep test logs private and turn off unmasked logging to clear the in-app history. Clipboard copies and terminal output persist separately.

### Build the app with browser links

From this module directory, use a patched JDK 21 and Xcode Command Line Tools on macOS 11 or later. To compile from source or embed a profile first, see **Build and verify** below.

```sh
./packaging/macos.sh --browser-links
```

Open `target/Wultra Authenticator.app` in Finder. The standard link-enabled bundle has the identifier `com.wultra.authenticator`, a `CFBundleURLTypes` entry for `wultra-authenticator` and a JVM setting enabling the AWT URI handler. Launching the JAR alone does not provide this integration. The app is ad hoc signed for local testing and has no Developer ID signature or notarization. If macOS prevents opening a downloaded build, build locally or use your organization's trusted signing process.

Other applications can claim or send a custom URL scheme. A link alone establishes neither the sending website's identity nor physical proximity. For a production rollout, use a signed application, an associated HTTPS domain with a native Universal Link handler, and an agreed server policy for same-device approval. See Apple's [custom scheme guidance](https://developer.apple.com/documentation/xcode/defining-a-custom-url-scheme-for-your-app) and [Universal Link integration](https://developer.apple.com/documentation/xcode/supporting-universal-links-in-your-app).

## Tracing HTTP, plaintext JSON and browser links

These controls and launch flags are only available when `DEBUG_ENABLED` is true. The full client starts with logging off. The standalone preview has no PowerAuth connection or debug controls. Profiles cannot enable tracing.

1. Open **Debug log** in the footer and select **Enable debug logging**. This records request and response summaries for successful and failed calls. Each pair shares a number and each entry has a UTC timestamp.
2. To inspect protocol plaintext and full HTTP traffic, select **Unmasked HTTP and plaintext** before starting the test. The footer turns red. The setting applies to new exchanges only. Earlier filtered messages marked `[omitted]` cannot be recovered.
3. **Pretty JSON** starts selected. It indents JSON objects and arrays and displays decoded keystore JWT payloads. Clear the checkbox to see the original text, including whitespace. Switching views uses the same captured entries. **Copy unmasked log** copies the displayed view.
4. Reproduce the problem with a test account. Read the response with the matching number. **Show latest** jumps to the latest messages if you paused on an earlier entry. Closing the window keeps the current mode.
5. Turn off **Unmasked HTTP and plaintext** or **Enable debug logging** to clear the in-memory history. **Clear log** clears the current history and leaves capture on. The viewer keeps up to 100 entries within a four-million-character budget per view. Both views discard the same entries.

**Use an isolated test account for unmasked logging.** Activation layer 1 contains the full activation code. A successful token creation response contains the token secret. The trace can also include incoming browser links, proximity codes, cookies, authentication headers, personal details and transaction data. Keep it private. Do not paste the unmasked log into chat or tickets. Review any excerpts before sharing them. Clipboard copies, screenshots and terminal output persist independently of the in-app history.

The screenshot shows the keystore request and response with synthetic, shortened values.

![Decoded JWT payloads above each keystore HTTP body in the unmasked debug window](docs/debug-log.png)

### Command line

For a filtered terminal log from startup, run

```sh
java -jar target/wultra-authenticator.jar --config /path/to/your-profile.json --debug
```

For unmasked HTTP and plaintext in both the viewer and the terminal, run

```sh
java -jar target/wultra-authenticator.jar --config /path/to/your-profile.json --debug --unmasked
```

The second command prints sensitive traffic to standard error with pretty-printed JSON and decoded keystore payloads. The checkbox affects only the viewer. The client rejects `--unmasked` without `--debug`. Turning on **Unmasked HTTP and plaintext** in the GUI alone keeps raw data in the viewer, even if the terminal is receiving filtered output. No automatic log file is created.

### What the trace contains

- Filtered mode records the route, HTTP status when available, selected correlation IDs and recognized error fields. It shows known PowerAuth message identifiers such as `POWER_AUTH_ACTIVATION_INVALID`. It omits other text that the display filter rejects, including messages with digits and some punctuation.
- Unmasked mode shows the full URL, headers visible to the client and the serialized HTTP bodies for requests, successful responses and errors, including errors inside HTTP 200 responses. The viewer escapes terminal control characters. Headers added later by the underlying HTTP stack or a proxy may be absent.
- For activation creation, activation status, token creation and password changes, unmasked logging also displays the original UTF-8 bytes as text immediately before encryption and after each successful decryption. The original view preserves whitespace and unknown JSON fields, subject to control-character escaping. The encrypted HTTP bodies stay visible for comparison. The logger does not serialize the device vault, password fields, private keys or SDK configuration. Values echoed by a server remain visible.
- Signed JSON that travels in the clear appears in the HTTP entries. The viewer leaves binary activation status blobs encoded. Malformed JSON, duplicate keys and bodies that exceed formatting limits fall back to the original text.
- The CMD library obtains temporary keys through a separate Spring client. A scoped adapter uses the private `DefaultRestClient.webClient` field to set the language and user agent on that single keystore request. It captures the actual HTTP bodies only when unmasked tracing is enabled. It restores the original client afterward. Recheck this implementation detail when upgrading CMD. If the adapter cannot attach, the keystore call uses the library defaults. If the hook is unavailable, the viewer labels JSON reconstructed from CMD events. Successful fallback responses lack HTTP status and header details.
- Response buffering is limited to 2 MiB. A failed connection may have no response. Enabling logging never resends a request. If an outcome is uncertain, check the device status and refresh the operation list before acting again.

### Reading the keystore exchange

The CMD library fetches a key when the supplied step context lacks one. The desktop client supplies a fresh context for each encrypted request and reuses the verified temporary key ID and secret in memory while they are valid. Each request still gets a fresh encryptor. The key is scoped to the enrollment service, application key, activation ID when present, and shared secret algorithm.

Expect one application key for enrollment and a separate activation key for status checks and token provisioning. The first request within ten seconds of expiry fetches a replacement. A session restart, change of scope, local reset, confirmed removal, invalid encrypted response or explicit key rejection also invalidates the cached key. A failed operation is never replayed to renew the key. If you start tracing after the key exchange, the log can show encrypted requests without a new keystore call.

For `/pa/v4/keystore/create`, find **Decoded JWT payload (unverified)** above each HTTP body. The request uses compact JWS in `requestObject.jwt`. The response carries the multi-signature JWS as JSON inside `responseObject.jwt`. Both original tokens remain in the HTTP entries.

Compare `applicationKey` and `challenge` within one exchange. Inspect `sharedSecretRequest.algorithm` and the encapsulation keys on the request. The response includes `sharedSecretResponse`, the temporary key ID in `sub` and validity timestamps. **Unverified** describes the display decoder. The CMD library and the application's protocol checks still validate the response independently. An unreadable payload leaves the HTTP body visible.

### Reading the two activation layers

Use the exchange number (for example `#2`) to follow one request. The app builds the inner layer first. For the response it opens the outer layer first.

| Entry | What to inspect |
| --- | --- |
| BEFORE ENCRYPTION · Activation layer 2 | Device information, public keys and shared secret request |
| BEFORE ENCRYPTION · Activation layer 1 | `type`, `identityAttributes.code` and the encrypted inner request in `activationData` |
| REQUEST | Full URL, client-visible headers and encrypted HTTP request body |
| RESPONSE | HTTP status, headers and response body |
| AFTER DECRYPTION · Activation layer 1 | Outer response, including the still-encrypted `activationData` |
| AFTER DECRYPTION · Activation layer 2 | Activation ID, counter data, server public keys and shared secret response |

An unencrypted HTTP 400 ends at RESPONSE. Look for the activation code in the outgoing layer 1 entry. A failed layer produces no plaintext for that layer. Clearing the log or changing capture mode discards pending entries from the previous capture session.

### Troubleshooting activation creation

An HTTP 400 response with `ERR_ACTIVATION` and `POWER_AUTH_ACTIVATION_INVALID` is a general activation failure. A successful temporary key request alone cannot establish that the code belongs to the selected application. Check the PowerAuth Server log for the underlying cause.

If `ActivationCreateServiceBehavior` reports that it could not obtain the code, the server has already decrypted the request. PowerAuth Server 2.2 looks for the exact code under the application identified by the SDK application key. At the time of the request the activation must be in `CREATED` and its expiry must be later than the server clock. The profile's `applicationName` only labels the device.

An administrator can check the record in the same deployment with this read-only query. Bind the activation ID from initialization and the application key from the SDK locally. The query returns neither the code nor the key.

```sql
SELECT a.application_id AS issued_for, v.application_id AS sdk_app,
       a.activation_status, a.timestamp_activation_expire, a.timestamp_last_change
FROM pa_activation a
LEFT JOIN pa_application_version v ON v.application_key = :application_key
WHERE a.activation_id = :activation_id
```

Check that both application IDs match and that the status was `1` (created) before submission. A record already in `2` (pending commit) or `3` (active) cannot be used for a second creation. The query shows the current state. Consult the status history if it has changed since the attempt. If everything matches, compare the code locally with the issued value and check for an earlier `Activation query failed` log entry. Keep codes out of shared logs. Use a fresh code for the intended application and environment for a new test.

## How it works

![Setup with activation code and two password fields](docs/welcome.png)

1. Enter a standard four-group activation code. Choose a PIN or password that passes the local checks and enter it twice. Both entries must match exactly. Selecting **Activate** replaces the form with a spinner until setup completes or requires further input. The client checks the code locally, then prepares device storage before submitting it.
2. With automatic commit the client can complete protocol confirmation immediately using the setup password. With external commit it displays the fingerprint and polls until the server commits. Follow the issuing channel's instructions and compare fingerprints where requested. Enter the password again to complete protocol confirmation if required. The client can resume after a restart. There is no SMS flow.
3. Startup and the **Refresh** button check registration status first and load pending operations only for an active device. Automatic refresh on an active device fetches only the list using the possession token. A spinner appears beside the last successful refresh time.
4. Review the selected operation. The clock on the left shows how long remains. Action buttons sit together on the right, respecting the server’s requested order. **Approve** requires possession and the PIN or password. The client checks the status and fetches the operation again before acting. A changed, missing or expired request requires a new review. Unsupported details, missing knowledge authorization and unsupported mobile safeguards disable approval. The client sends the original operation data. It never reconstructs that data from the displayed fields.
5. **Reject** uses possession with a reason. It never requests the password.

| Rejection choice | Value sent |
| --- | --- |
| The operation data is incorrect | `INCORRECT_DATA` |
| I did not submit this operation | `UNEXPECTED_OPERATION` |
| I prefer not to say | `UNKNOWN` |

### Automatic refresh and recovery

`pendingSeconds` controls registration status checks while an activation awaits an external commit. `operationsSeconds` controls the inbox after activation. These phases never poll concurrently. Each defaults to three seconds, so omit both settings to use that interval. Keeping separate settings lets administrators adjust the continuous inbox load independently of the short setup period.

On an active device, the client schedules the next operation poll three seconds after a successful list request finishes. An explicit `operationsSeconds` value in the profile overrides this default. The attempts counter shows the most recently verified value. A manual refresh, an approval or a rejection checks status again. Pending, unconfirmed and blocked registrations continue to poll for status changes on their respective intervals.

If a background list request returns HTTP 401, HTTP 403 or HTTP 400 with `INVALID_ACTIVATION`, the client checks status once. The [Mobile Token API](https://developers.wultra.com/components/enrollment-server/2.2.x/documentation/Mobile-Token-API) documents 401 and the specific 400 response. The client also handles 403 defensively. A verified block or removal clears the inbox and any browser proof. A failed status check must succeed before the next list request.

If the device is still active, the client backs off and retries the list on the next poll. Only a 401 discards a cached token, at most once until a list request succeeds. Other list failures such as timeouts use the same backoff without a status request. During recovery the last successful timestamp stays visible and decisions remain disabled. Consecutive failures delay the next poll by 3, 6, 12, 24, 48 and then 60 seconds. A successful refresh restores the configured interval.

### Desktop badges and notifications

The following describes the defaults with both `badges` and `notifications` enabled. The [feature settings](#feature-availability) allow independent control.

The first successful inbox refresh for an activation displays the pending count quietly. Later refreshes compare operation IDs. A new ID triggers one notification per refresh, even if a different operation disappeared at the same time. Reordering the list, translating an operation and retrying an unchanged list after network loss are silent. A failed refresh preserves the displayed list, except for decisions the server already confirmed. An empty inbox, a blocked or removed registration and quitting clear the count.

Keep the app running, including when minimized. Desktop alerts use the existing poll cycle and require no additional server calls. There is no push service or background agent after exit. English and Czech notifications use locally defined text. They contain no account, operation ID, amount, code or server message. Open the app to review and act on a request. Notifications cannot authorize it.

| Platform | Pending count | New operation |
| --- | --- | --- |
| macOS | Dock icon | The packaged app asks for permission after the first successful list. Allow alerts in System Settings → Notifications. A standalone JAR supports the Dock count only. |
| Windows | Taskbar overlay if supported, otherwise the window icon and title | Windows system tray message. The tray icon appears on the first new arrival and goes away when the inbox empties. |
| Linux | Compatible launchers via the Unity LauncherEntry D-Bus signal. The app also updates its window icon and title. | Desktop notification via `/usr/bin/notify-send`. Install `libnotify-bin` on Debian or Ubuntu if the command is missing. |

The window icon and Windows overlay display `99+` above 99. The inbox always shows the exact count. Desktop settings can hide badges and banners. Blocking notifications leaves refresh and decisions available. The offline preview does not use desktop indicators.

The DEB and RPM packages already include the launcher and desktop entry. For the portable Linux archive, use the [per-user menu installer](#install-the-handler-once) for both the Linux launcher and browser handoff. The static desktop file in `packaging/` is for bare JAR installations and has no URL handler.

Keep the desktop entry filename unchanged. The launcher must support count badges and the session must provide GLib GIO and a local D-Bus session address. The count and its visibility are published on the session bus. Desktops that use a fixed icon and ignore launcher counts still show the count in the window title.

### Browser links and removal

Requests with a required proximity check need a fresh [browser link](#same-computer-browser-links) before approval. Rejection remains available.

**Remove activation** on an active device requires the password and requests removal on the server. A blocked device continues polling for an unblock. If you have a new activation code, choose **Start new activation…** and confirm **Remove locally**. The app checks the status again and clears only this device’s saved activation if it is still blocked. It does not remove the server registration. Once the server reports a removed device, **Activate again** clears local state before new setup. If a response is lost, check status and operations before taking further action. Decisions are never retried automatically.

![Local restart option on a blocked device](docs/blocked.png)

## Code organization

The root package contains only the [Authenticator launcher](src/main/java/com/wultra/authenticator/Authenticator.java) and its nested startup options. It loads the distribution and deployment profile and connects the packages under `com.wultra.authenticator`. The link-enabled bundle uses `OperationLinks` to validate incoming desktop URIs and hand short-lived proofs to the controller. The operation view receives a link reference, operation ID and expiry time. Only an explicitly enabled unmasked trace includes the raw URI.

| Package | Responsibility |
| --- | --- |
| `branding` | Display name, color roles, palette defaults and localized support resources. Uses the JDK alone. |
| `ui` | Swing views, dialogs, localized labels and the profile chooser. Sends actions to the controller and renders immutable snapshots. |
| `desktop` | Sets native window appearance, observes inbox changes and delivers badges and localized alerts. |
| `links` | Accepts macOS open events, coordinates Windows and Linux process handoff and validates browser links before passing proofs to the controller. |
| `core` | Activation and decision rules, operation models, languages, the client interface, polling and the presentation contract. Uses a caller-supplied dispatcher and has no Swing, HTTP or CMD dependencies. |
| `powerauth` | Distribution and PowerAuth 4 profile parsing, CMD step adapters, session state and the Mobile Token API. Maps server data to domain objects. |
| `network` | HTTP transport, request and response tracing, display-only JSON and JWT formatting, error filtering and the CMD keystore HTTP observer. |
| `storage` | Per-namespace activation records, exclusive vault access, hardware key wrapping and OS key stores. |
| `diagnostics` | In-memory log, capture lifetime and independent console permissions. |

The default offline preview compiles the UI, workflows and diagnostics with the JDK alone. A custom build uses the bundled profile parser at build time. Both preview JARs run with the JDK alone. The architecture test uses `jdeps` to check package dependencies in both compiled classes and the packaged application.

### PowerAuth CMD integration

The CMD library has no callback for the original inner activation request bytes. The local `ActivationStep` extends `PrepareActivationStep` and adapts the protected request assembly method for the two supported version 4 hybrid algorithms. CMD builds the outer request, serializes the payloads and processes the response, including key derivation. Both debug settings follow the same request assembly path. In unmasked mode a per-request decorator observes the bytes supplied to and returned by the library encryptors. It does not re-encrypt or replay any request.

When upgrading CMD, review this adapter against `AbstractActivationStep.addEncryptedRequest`. The offline tests compare the desktop request with the upstream step and check the logged bodies against the synthetic server's actual plaintext for both supported algorithms.

## Storage and dependencies

Within a storage namespace the client isolates activations by both URLs, the serialized SDK configuration and algorithm. Changing any of these can select a different local record. Display name and polling changes keep the same record. Only one instance can use a profile in a given namespace at a time.

The table shows the default Wultra locations. In a customer build, `storageNamespace` replaces the `Wultra Authenticator` or `wultra-authenticator` directory component and scopes OS key names and record bindings. The namespace defaults to the package ID. Choose a unique namespace per installed customer app and keep it stable across upgrades. See [distribution settings](BRANDING.md#distribution-settings).

The client generates a random 256-bit key to encrypt the activation state and inbox token with AES-GCM. It verifies a hardware wrap and unwrap before submitting the activation code. If that fails during setup, it uses an independent key in the OS store and verifies readback. If neither works, setup stops before sending the code. There is no plaintext fallback.

| Platform | Preferred protection | OS fallback | Profile directory |
| --- | --- | --- | --- |
| macOS | Secure Enclave P-256 key and ECIES | Login Keychain | `~/Library/Application Support/Wultra Authenticator/<profile-id>/` |
| Windows | Microsoft Platform Crypto Provider, TPM RSA-2048 with OAEP-SHA256 | Current-user DPAPI | `%LOCALAPPDATA%\Wultra Authenticator\<profile-id>\` |
| Linux | TPM 2.0 sealing | Desktop Secret Service | `$XDG_DATA_HOME/wultra-authenticator/<profile-id>/` |

An **amber warning triangle** next to the environment identifies OS protection. Hover over the icon for a description in the selected language. The warning reflects the current record, including after a restart. No indicator is shown while the protection level is unknown or in the in-memory preview.

The authenticated header of `activation.bin` records the protection method and any wrapped key. The client replaces the record atomically and persists the advanced counter before sending authenticated decisions. A saved hardware record requires the same hardware key to reopen. Loss of access leaves the file intact. Restore access and refresh. Changing providers requires a fresh registration.

Hardware wrapping protects the record at rest. The unlocked application handles the data key and PowerAuth state in memory and performs protocol operations in Java. This design trusts the running process, OS account, credential provider and device drivers. It provides no independent hardware attestation. A virtual machine may present an emulated TPM.

### Linux desktop

Run the JAR in the user's graphical session. If `XDG_DATA_HOME` is unset or relative, data goes under `~/.local/share/wultra-authenticator/`. The profile directory is private to the user (0700) and the record and lock files use 0600.

- **TPM** requires `tpm2-tools` in `/usr/bin`, access to the kernel resource manager at `/dev/tpmrm0`, an ECC storage primary and an owner hierarchy usable without an owner password. The app seals the data key and profile identifier together. It uses no persistent handle or boot-state policy. Access to the sealed file on that device is controlled by user file permissions. Clearing the TPM can make the record inaccessible.
- **Fallback** requires `/usr/bin/secret-tool` (on Debian or Ubuntu, `libsecret-tools`) and a usable persistent Secret Service collection on the session bus, for example GNOME Keyring. Unlock the keyring if prompted. Ensure the desktop keyring is configured for encrypted persistent storage. The app cannot verify how each provider stores its secrets.
- Install the utilities through the distribution. Run as the normal desktop user. The app checks paths and ownership and sends secret inputs through pipes. It does not support a Flatpak portal as a keyring substitute.
- The Java client handles enrollment, polling and ordinary operation decisions. The DEB and RPM packages already include the launcher and desktop entry. For the portable Linux archive, use the [per-user menu installer](#install-the-handler-once) for browser links. Proximity-required operations still require a matching link.

### macOS and Windows

The macOS hardware provider uses the data protection keychain. Provision the signed host application's keychain access groups according to [Apple TN3137](https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains). A bare JAR or a locally packaged ad hoc app may use the login Keychain fallback even on a Mac with a Secure Enclave. Test the final signed bundle under the intended user account.

On Windows, the app checks the hardware provider type and key properties, including export and usage policy, before accepting a TPM key. If the device or provider does not support the required policy and OAEP parameters, a new registration uses DPAPI. The application restricts the profile directory to the current user.

### Optional native storage check

On a test machine, run this from the module directory with JDK 21. It creates a random test profile and uses the real local provider. It never submits an activation code or contacts a server.

```sh
java -cp target/wultra-authenticator.jar packaging/CheckStorage.java --native
```

The check writes synthetic data, closes and reopens the vault, compares the result and removes the test record and key. On success it reports `HARDWARE` or `OPERATING_SYSTEM`. If interrupted or denied access, the printed temporary profile can help identify leftover test files or keys. This verifies the JDK launcher’s access. The signed macOS application has its own entitlements.

### Dependencies

The application calls the CMD library in-process. It keeps the CMD and HTTP framework loggers off, avoids the CLI status file, and clears password arrays after use. Some CMD APIs require immutable Java strings, so immediate removal of all copies from JVM memory cannot be guaranteed. The application's HTTP transport limits response size, rejects redirects and uses request deadlines. The CMD library uses its own REST client for temporary keys.

## Build and verify

The [parent](../pom.xml) manages dependency versions, including the sibling CMD library. The [module POM](pom.xml) inherits the reactor version. It keeps `desktop.version` separate for the application manifest, User-Agent and native installers. The build skips Maven deployment of the desktop artifact.

A development branch may require Wultra snapshots. If your Maven settings already provide them, run [Quick start](#quick-start) directly. Otherwise build the matching branches of [powerauth-crypto](https://github.com/wultra/powerauth-crypto), [java-core](https://github.com/wultra/java-core) and [powerauth-restful-integration](https://github.com/wultra/powerauth-restful-integration) in that order. For CMD `2.4.0-SNAPSHOT`, use source revisions that produce the same version. With all four checkouts in one directory, start at the **CMD repository root**.

```sh
mvn -f ../powerauth-crypto/pom.xml -Dmaven.test.skip=true -Dmaven.javadoc.skip=true install
mvn -f ../java-core/pom.xml -pl bom,rest-client-base -am -Dmaven.test.skip=true -Dmaven.javadoc.skip=true install
mvn -f ../powerauth-restful-integration/pom.xml -pl powerauth-restful-model -am -Dmaven.test.skip=true -Dmaven.javadoc.skip=true install
mvn -pl powerauth-desktop-authenticator -am clean verify
```

Tests use synthetic credentials, generated keys, local test services and temporary storage. The real deployment profile is optional. The desktop tests run headlessly. The client JAR uses the adjacent `target/lib` directory. A clean build removes stale dependencies after a branch change. The Maven source and JavaDoc JARs are generated under `target/`.

Before native packaging, run the following check from **this module**. The scripts also perform it automatically.

```sh
sh packaging/verify-runtime.sh
```

The check compares the exact library set with the [inventory](licenses/runtime-libraries.tsv), verifies the pinned third-party hashes and compares first-party snapshots with the build inputs. The local CMD library must match the sibling build. Keep the reactor outputs and Maven cache available until packaging finishes.

On macOS, the native test uses a mock notification center and requires no alert permissions.

```sh
mkdir -p target
xcrun clang -Wall -Werror -fobjc-arc -mmacosx-version-min=11.0 -framework Foundation -framework UserNotifications packaging/test/NotificationsTest.m -o target/test-center
target/test-center
```