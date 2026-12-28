# Wultra Desktop Authenticator

A Java Swing client for PowerAuth 4 on macOS, Windows and Linux. It uses the [PowerAuth CMD library](../powerauth-java-cmd-lib) to register a device and approve or reject pending operations.

[Try it offline](#try-it-offline) · [Configure a deployment](#deployment-profile) · [Package the app](#package-the-app) · [Review a release](REVIEW.md) · [Apache License 2.0](../LICENSE.txt)

## Quick start

From the repository root, use JDK 21 and Maven 3.9. The `desktop` profile activates automatically on JDK 21 or later. Maven builds the CMD library alongside the app.

```sh
mvn -pl powerauth-desktop-authenticator -am clean verify
cd powerauth-desktop-authenticator
java -jar target/wultra-authenticator.jar
```

Choose a trusted deployment profile from your administrator. The [example](examples/authenticator.json) contains placeholders. To select a profile on launch, append `--config /path/to/profile.json`. Keep `target/lib` beside the JAR.

Run the remaining commands from **this module** unless stated otherwise. If Maven cannot resolve a Wultra snapshot, see [Build from source](REVIEW.md#build-from-source).

## Try it offline

The default preview needs only a POSIX shell and JDK 21. It uses the same views and controller with synthetic data. Restart to reset it.

```sh
./preview/build.sh
java -jar target/wultra-authenticator-preview.jar
```

Approve a sample operation with **4826** or choose a rejection reason. To try setup, select **Remove activation**, enter the current preview PIN, then choose **Automatic commit** or **External commit**. Enter a new test PIN twice, for example **7392**. The preview simulates external commit after five seconds.

![Two pending operations and a selected payment in the desktop client](docs/operations.png)

## Register a device

1. Check the environment in the header. Enter the four-group activation code and a matching PIN or password twice. The app checks both entries and prepares [local storage](#activation-storage) before sending the code.
2. With automatic commit, the app uses the setup password to confirm the activation. With external commit, follow the issuer’s instructions, compare the fingerprint if requested and wait for the server to commit. Enter the password again when prompted. Setup can resume after a restart. SMS commit is unsupported.
3. Use the footer to change the language or theme. The app saves these preferences per storage namespace. The language also sets `Accept-Language` and the language in `User-Agent`. Server-provided text depends on the translations available on the server.

<details>
<summary>Setup, external commit and dark mode</summary>

![Activation form](docs/welcome.png)
![Czech activation form](docs/welcome-cs.png)
![Waiting for external commit](docs/pending.png)
![Pending operations in dark mode](docs/operations-dark.png)

</details>

## Review an operation

Select a pending request and check its details and time remaining. If prompted, use **Review** to complete the server’s warnings in order. Drag a confirmation slider or focus it and hold the right arrow. Closing the review cancels it. A required proximity check needs a [browser link](#same-computer-browser-links).

- **Approve** requires possession and your PIN or password. The app rechecks registration and the operation before signing the original data. Changed or expired requests, unsupported safeguards and missing knowledge authorization prevent approval.
- **Reject** uses possession and a reason. The choices map to `INCORRECT_DATA`, `UNEXPECTED_OPERATION` and `UNKNOWN`. No password or proximity code is needed.
- **Change PIN/password** asks for the current credential and the new one twice. **Remove activation** requests removal on the server and clears local state after confirmation.

The header and password dialog show the last verified attempt count. After an explicit denial the dialog shows one error and allows a retry if the device and request remain eligible. A linked retry needs a fresh link. If the result is uncertain, refresh before acting again. The app never retries a decision automatically.

<details>
<summary>Warnings, approval, feedback and device management</summary>

![Warning with countdown](docs/pre-approval.png)
![Approval retry with two attempts remaining](docs/approval.png)
![Operation result above the list of pending operations](docs/operation-toast.png)
![Changing a password](docs/password-change.png)
![Confirming removal](docs/remove.png)
![Local recovery on a blocked device](docs/blocked.png)

</details>

### Automatic refresh and recovery

Startup and **Refresh** check registration first, then load pending operations for an active device. Automatic refresh runs one poll at a time. Set the delay after each successful poll in the deployment profile using whole seconds from 1 to 3600.

| Registration state | Automatic request | Setting | Default |
| --- | --- | --- | --- |
| Waiting for external commit | Status | `pendingSeconds` | 3 s |
| Awaiting confirmation | Status | `statusSeconds` | 30 s |
| Active | Operations only | `operationsSeconds` | 3 s |
| Blocked | Status | `blockedSeconds` | 15 s |

An automatic poll checks registration once if listing operations or creating a token returns HTTP 401, HTTP 403, or HTTP 400 with `INVALID_ACTIVATION`. Only a 401 from the list can discard the cached token, once until a list succeeds. If token creation fails, use **Refresh** to allow a new attempt. After a failed status check, the app verifies registration before fetching operations again. During recovery the app disables decisions and retries refresh after 3, 6, 12, 24, 48 and then 60 seconds.

A verified block or removal clears the operation list and browser proof. A blocked device keeps checking for an unblock. With a new code, choose **Start new activation… → Remove locally**. The app checks that the device is still blocked before forgetting the local record. The server registration remains. For a removed device choose **Activate again**.

### Desktop badges and notifications

The first successful poll sets the operation count silently. Later refreshes notify once if new operation IDs appear. Alerts contain no transaction details. Keep the app running, even if minimized.

| Platform | Pending count | New operation |
| --- | --- | --- |
| macOS | Dock badge | Allow notifications for the packaged app |
| Windows | Taskbar overlay or window icon and title | System tray message |
| Linux | Compatible launchers via D-Bus, plus window icon and title | `/usr/bin/notify-send` |

## Deployment profile

Use the [complete JSON example](examples/authenticator.json) as a template. Profiles control server addresses and trusted keys. Keep activation codes, passwords and private keys out of them. The parser rejects unknown or duplicate fields and profiles over 64 KiB. Use HTTPS base URLs without credentials, queries or fragments.

| Field | Value or default |
| --- | --- |
| `enrollmentUrl` | Required base including context path, before `/pa/v4` |
| `mobileSdkConfig` | Required serialized SDK configuration with matching P-384 and ML-DSA public keys |
| `operationsUrl` | Base before `/api/auth/token/app`. Defaults to `enrollmentUrl` |
| `version` | `"4.0"` only |
| `algorithm` | `EC_P384_ML_L5` (ML-DSA-87) by default, or `EC_P384_ML_L3` (ML-DSA-65) |
| `applicationName` | Device label sent on activation. Defaults to the effective display name |
| `languages`, `defaultLanguage` | Ordered, unique tags, initially `["en", "cs"]`. Defaults to the first tag. A single tag hides the selector |
| `defaultAppearance` | `light` or `dark`. Defaults to `light`. Saved preferences take precedence when available |
| `features` | Optional booleans `changePassword`, `removeActivation`, `notifications`, `badges` and `browserLinks`. Each defaults to enabled if the build permits it |
| `branding` | Optional `displayName` (1–48 characters) and `light` or `dark` color overrides by role in `#RRGGBB`. See [branding](BRANDING.md) |
| `passwordPolicy` | [Local credential checks](#pin-and-password-policy) |

See [polling settings](#automatic-refresh-and-recovery) for the four timing fields. Disabling removal leaves blocked-device recovery available. Disabling browser links leaves any server requirement for proximity in force.

### PIN and password policy

The app checks new credentials offline during activation and password changes. Existing credentials continue to work. Both entries must match exactly, including spaces.

| Field in `passwordPolicy` | Default | Rule |
| --- | --- | --- |
| `minLength` | `4` | Integer from 1 to 128. Counts Unicode code points excluding surrounding whitespace |
| `maxLength` | Unbounded | Integer at least `minLength`. Counts all code points including whitespace. The example uses 64 |
| `numericOnly` | `false` | Restrict input to digits 0–9 and preserve leading zeros |
| `checkSimplePasswords` | `true` | Reject predictable sequences, repeated characters or pairs and common English and Czech passwords or PINs |

For a six-digit PIN, set both lengths to `6` and `numericOnly` to `true`.

### Bundle a profile

Place `authenticator.json` in a private directory. From the **repository root** run the following command using its absolute path.

```sh
mvn -pl powerauth-desktop-authenticator -am clean verify -Dconfig.dir=/path/to/profile-directory
```

The [default template](src/main/resources/authenticator.json) opens the chooser. A valid bundled profile skips it. A manual selection or `--config` replaces the entire profile for that session. Setting `lockedProfile` in [distribution.json](src/main/resources/distribution.json) requires a valid bundled profile and prevents overrides. Anyone with the JAR can read its bundled JSON.

Use the [customer build guide](BRANDING.md#build-and-package) for package identity, icons, help text, storage isolation and mandatory feature limits. Set [`DEBUG_ENABLED`](src/main/java/com/wultra/authenticator/diagnostics/BuildFeatures.java) to `false` and rebuild to disable all diagnostic controls, capture and launch flags. Profiles cannot override this switch.

## Activation storage

If a local write fails, closing the app retries the save without repeating a server request. If the retry fails, choose **Keep open**, restore storage access and select **Refresh**. **Quit without saving** can lose the activation or the latest password change.

The app encrypts `activation.bin`, including the possession token for polling, using AES-GCM with a random 256-bit key. At setup it tests hardware protection first, then an independent OS-protected key if needed. An amber triangle beside the environment indicates OS fallback. Setup stops if both providers fail.

| Platform | Preferred protection | OS fallback | Default data directory |
| --- | --- | --- | --- |
| macOS | Secure Enclave P-256 | Login Keychain | `~/Library/Application Support/Wultra Authenticator/` |
| Windows | TPM RSA-2048, OAEP-SHA256 | Current-user DPAPI | `%LOCALAPPDATA%\Wultra Authenticator\` |
| Linux | TPM 2.0 sealing | Desktop Secret Service | `$XDG_DATA_HOME/wultra-authenticator/` |

Each storage namespace separates records by both service URLs, SDK configuration and algorithm. Keep the namespace stable across upgrades. Reopening a record requires its original key. Restore provider access if it fails. Switching providers requires new registration. A bare JAR or ad hoc macOS build may use the login Keychain even on supported hardware.

### Linux desktop

Run as the signed-in desktop user. The default data root is `~/.local/share` when `XDG_DATA_HOME` is unset or relative.

- TPM support requires `tpm2-tools` in `/usr/bin`, access to `/dev/tpmrm0`, an ECC storage primary and an owner hierarchy usable without a password. File permissions control access to the sealed record on that device. Clearing the TPM may invalidate it.
- Fallback requires `/usr/bin/secret-tool` (`libsecret-tools` on Debian or Ubuntu) and an unlocked, persistent Secret Service collection on the session bus. Verify that the desktop keyring encrypts its storage.

## Package the app

After [Quick start](#quick-start), keep the Maven build outputs available and run `sh packaging/verify-runtime.sh`. Native packages include a Java runtime. Review the [release checklist](REVIEW.md#before-production-deployment) before distribution.

### macOS

Use JDK 21 and Xcode Command Line Tools on Apple silicon. Move any existing target bundle aside first.

```sh
./packaging/macos.sh --browser-links
```

The script creates `target/Wultra Authenticator.app` with an ad hoc signature for local testing. The displayed version comes from the JAR. Set `MAC_BUILD_NUMBER` to override the macOS build number. Omit `--browser-links` to skip registering the scheme.

### Package Windows and Linux

Use a POSIX build host with JDK 21 and a matching x64 Java 21 desktop runtime for each target. Supply a fresh output directory. Windows also needs Clang, `llvm-rc` and `lld-link`.

```sh
./packaging/portable.sh windows /path/to/windows-jre target/windows
./packaging/portable.sh linux /path/to/linux-jre target/linux
```

Follow the [Windows installer guide](packaging/windows/README.md) for NSIS or the [Linux package guide](packaging/linux/README.md) for DEB and RPM builds, installation and removal. Uninstalling preserves the registration. Use **Remove activation** first if you intend to revoke it.

## Same-computer browser links

### Install the handler once

Windows and Linux installers handle registration and removal. Unregister any earlier portable copy first. A bare JAR and the preview do not install handlers.

| Package | Register | Remove |
| --- | --- | --- |
| macOS with browser links | Move the app to Applications and open it | Quit and remove the bundle |
| Portable Windows | Run **Register browser links.cmd** | Run **Unregister browser links.cmd** |
| Portable Linux | Run `./install-menu-entry.sh` as the desktop user with `xdg-utils` | Run `./install-menu-entry.sh --uninstall` |

### Try the handoff

1. Open a pending test operation. Complete any warnings before requesting a fresh code if time is short.
2. Open [browser-link.html](examples/browser-link.html) locally on the same computer. Enter the operation ID and a fresh 6–8 digit proximity OTP from your authenticated test backend. Preserve leading zeros. Never enter your PIN on the page.
3. Open the link. The app refreshes the operation list and selects the matching operation. Verify the details and approve explicitly in the app. A link alone never submits a decision.

The default format is `wultra-authenticator://operation?oid=demo-operation-001&potp=00123456`. Pass exactly one `oid` (1–512 ASCII letters, digits or `._~-`) and one `potp`. The app holds one code for up to 30 seconds from receipt. Expiry, cancellation, a changed operation, a failed refresh or an approval attempt requires a fresh link. Only the server can validate the OTP.

Other apps can claim a custom scheme. Windows and Linux may expose the incoming URI in launcher arguments. Keep codes out of website logs, analytics and persistent storage. Review the [handoff requirements](BRANDING.md#browser-handoff) before deployment.

![Browser link selecting a pending operation](docs/browser-link.png)

## Debug a request

Logging starts off. With diagnostics compiled in, open **Debug log → Enable debug logging** for filtered summaries. Match requests and responses by exchange number and UTC time. For terminal output from launch, append `--debug` to the JAR command.

**Use an isolated test account for unmasked logging.** Select **Unmasked HTTP and plaintext** before reproducing the issue, or launch with `--debug --unmasked` for terminal output too. The trace can include activation codes, token secrets, cookies, personal data and proximity OTPs. Never share raw logs.

- **Pretty JSON** formats both directions and decodes the request and response JWT payloads for `/pa/v4/keystore/create`. The viewer’s decoder does no verification. The app skips this request while a cached key is valid outside its renewal window. Clear the checkbox to see original text.
- For activation, inspect layer 2 (device data) and layer 1 (`identityAttributes.code` and encrypted `activationData`) before encryption. The HTTP request and response show client-visible headers and bodies. Successful decryption opens layer 1 then layer 2. An unencrypted HTTP 400 ends at the response.
- For `ERR_ACTIVATION`, check the corresponding server log. Verify the code belongs to the selected application and environment, was still in `CREATED` and had not expired when submitted.
- Follow the same `#L` identifier from `RECEIVED` through `MATCHED` to `READY` for browser links. `READY` means the code is available for user review. `BLOCKED` records the local reason when approval is unavailable.

Closing the window keeps capture running. Turn off unmasked mode or logging to clear in-memory history. Clipboard copies and terminal output persist separately.

![Decoded keystore payloads with synthetic values](docs/debug-log.png)
