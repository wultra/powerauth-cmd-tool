# Branding a desktop authenticator

Keep one branding directory and one distribution file per customer. Use a separate deployment profile per environment. This lets the same customer use the same icon, name and colors across test and production. Keep the enrollment and operations hosts visible. The interface displays their real values.

## Start with the sample

Paths in this guide are relative to the `powerauth-desktop-authenticator` module unless a step specifies the repository root. Maven uses [the Wultra branding](examples/wultra) by default. Copy the files in [the Example Bank Key sample](examples/branding) into a customer directory and replace the sample artwork with approved assets.

| File | Purpose |
| --- | --- |
| `branding.json` | Required for a brand directory. Contains `displayName`, `light` and `dark` directly. An empty object uses the defaults. |
| `app-icon.png` | Square desktop icon. A 1024 × 1024 PNG with transparency works well. |
| `logo-light.png` | Header symbol for the light theme, drawn in a 32 × 32 area beside the name. |
| `logo-dark.png` | Header symbol for dark backgrounds. |
| `strings_en.properties` | Optional English setup and support wording in UTF-8. |
| `strings_cs.properties` | Optional Czech wording, independent of the English file. |
| `support.properties` | Optional shared contacts and public information. |
| `support_en.properties`, `support_cs.properties` | Optional language-specific overrides for individual support fields. |

Use an icon or symbol without an embedded wordmark. Header graphics retain their proportions. Supply a single logo to reuse it in both modes. With only an app icon, the header uses that image. With only header logos, the build derives a desktop tile. Omitting all artwork uses the built-in Wultra symbol. PNG inputs are limited to 4 MiB each and 2048 pixels per side. The client reads assets bundled in the JAR. Profile image URLs and file paths are unsupported.

## Preview

From the CMD Tool repository root, use Maven and JDK 21 to build the desktop module and its dependencies. The preview uses the libraries in `target/lib` to read custom branding at build time.

```sh
mvn -pl powerauth-desktop-authenticator -am clean verify
cd powerauth-desktop-authenticator
./preview/build.sh --branding examples/branding --distribution examples/distribution.json
java -jar target/wultra-authenticator-preview.jar
```

To preview another customer, change the branding directory and distribution file. After editing those files, rerun the two preview commands from the module directory.

Use the footer to check light and dark themes and both languages. The preview starts with sample operations. Choose **Remove activation** and use preview PIN `4826` to see onboarding. The preview demonstrates appearance and Help information without a deployment, SDK configuration, activation code or OS key store. Its sample workflow is independent of the deployment’s feature limits. Verify the actual restrictions in the client build.

## Edit colors

A short standalone `branding.json` can look like this.

```json
{
  "displayName": "Example Bank Key",
  "light": { "primary": "#006B58", "accent": "#006B58" },
  "dark": { "primary": "#007A64", "accent": "#51E0BD" }
}
```

For an existing app, put the same object under `branding` in the deployment JSON and reopen the app with that profile. For every role the priority is selected deployment, packaged brand, built-in value. A selected external deployment replaces the entire embedded deployment. Keep only the customer-specific overrides you intend. The full example in `examples/authenticator.json` explicitly sets every color to the Wultra default, so copying it unchanged overrides a custom brand.

Use six-digit `#RRGGBB` strings. Unknown names, duplicate keys and invalid color formats cause a validation error. Use independent overrides for each theme. The app preserves your exact colors. Review contrast in both modes, including the disabled and selected states.

| Interface area | Roles |
| --- | --- |
| Window and cards | `background`, `surface`, `border` |
| Text and fields | `text`, `secondaryText`, `field`, `outline`, `focus`, `selection` |
| Links and emphasis | `accent`, `highlight` |
| Selected operation | `operationAccent` for the border and title, `operationHighlight` for the background |
| Buttons and pending count | `primary`, `secondary`, `danger`, `actionText`, `disabled`, `muted` |
| Status and feedback | `success`, `successBackground`, `warning`, `warningBackground`, `error`, `errorBackground`, `errorBorder` |
| Built-in symbol | `logo`. PNGs keep their own colors. |

Windows and Linux icon overlays use the light theme's `primary` and `actionText`. macOS controls the Dock badge. The OS draws native dialogs and title bars.

## Adjust names and wording

The selected `displayName` appears in the main window, debug viewer, alerts and browser handoff instructions, and on newly created OS credential labels. Use 1–48 plain text characters. A long header name is abbreviated visually. The window title and header tooltip show it in full. Set `applicationName` separately only if the server should record a different activation name. Existing credential labels keep their original names.

The application inserts the product name into English and Czech message templates. To adjust onboarding or support, add any of the following keys to the corresponding `strings_*.properties` file. Omitted entries keep the original translation for that language.

| Keys | Use |
| --- | --- |
| `activation.welcome` | Setup heading. Keep it short, up to 32 characters. |
| `activation.setupInfo`, `activation.setupPinInfo` | Instructions for a password or a digits-only PIN. |
| `activation.pendingInfo` | Where to complete an external activation. |
| `activation.blockedInfo`, `activation.removedInfo` | How to reach the bank or request a new activation code. |
| `operations.emptyHint` | How the user will receive requests. |

Use single-line literal text, up to 240 characters for body copy and 16 KiB per file. Omit unused keys. The build rejects duplicate or unsupported keys. The customer files cannot change approval actions, fraud warnings, attempts, or transaction data supplied by the server.

## Help, privacy and legal information

Bundle `support.properties` beside `branding.json`. The example uses a shared file for contacts and English wording. Its Czech file replaces only the URLs and legal text. The English and Czech files each inherit from the base file. The deployment profile cannot replace these details.

```properties
email=support@bank.example
phone=+1 202 555 0147
helpUrl=https://bank.example/en/key/help
privacyUrl=https://bank.example/en/privacy
legalUrl=https://bank.example/en/key/terms
legalText=Example Bank Key is provided by Example Bank.
```

Use plain text and absolute ASCII HTTPS URLs without credentials. Each UTF-8 file has a 16 KiB limit. Omit unused keys. The client shows a circled **i** in the header when the selected language has support information or the build provides an update link. The dialog displays contacts, publisher, version and update channel. Users can copy the contact information or choose a web link to open in their browser. The app does not fetch these pages at startup. Clicking a link in the preview also opens the website in the system browser. Use only public demonstration links that are safe to open.

## Distribution settings

Compare `examples/distribution.json` with `src/main/resources/distribution.json`. The distribution file goes into the JAR at build time. The deployment profile cannot override these identifiers, contacts or update settings.

| Build field | Default | Purpose |
| --- | --- | --- |
| `publisher` | `Wultra` | Native package vendor and publisher in Help |
| `packageId` | `com.wultra.authenticator` | macOS bundle ID, Linux desktop entry, notification identity and HTTP User-Agent |
| `storageNamespace` | `packageId` | Local registration files, OS key names, record bindings and preferences |
| `lockedProfile` | `false` | When true, only a valid embedded deployment is accepted. No picker or `--config` override |
| `features` | All permitted | Maximum set of optional features available to the deployment |
| `linkScheme` | `wultra-authenticator` for the standard package | Other packages default to no custom scheme. An empty string disables it explicitly |
| `verifiedDomains` | `[]` | Up to 32 unique, exact lower-case HTTPS hosts for operation links. No wildcard, path or port |
| `appleTeamId` | Optional | Ten uppercase letters or digits for the website association template |
| `distributionMode` | `managed` | Managed updates reject an update URL. `direct` and `store` permit a manual update link |
| `updateChannel` | `stable` | Channel label in Help. Use a value such as `beta` and supply its matching URL |
| `updateUrl` | Optional | Public HTTPS page opened by the user. No automatic checks, downloads or installs |

The five optional booleans under `features` are `changePassword`, `removeActivation`, `notifications`, `badges` and `browserLinks`. A deployment can disable a permitted feature. It cannot restore a feature withheld at build time. The removal flag controls remote removal of an active registration. A blocked user retains local recovery.

Use unique lower-case reverse DNS identifiers for each installed customer app. Use ASCII letters, numbers, hyphens and dots, up to 64 characters. A customer package cannot reuse the Wultra storage namespace or link scheme. For separate production and testing installations, assign distinct package IDs, storage namespaces and link handlers.

The standard build keeps its historical storage locations. For customer namespaces the app uses `<storageNamespace>/<profile-id>` under the platform application data root. A namespace separates file and key lookups for apps using the same backend. It does not create an OS access boundary between processes running under the same account. Keep the namespace and signing identity stable for upgrades. A changed namespace starts with empty local state. No automatic migration occurs.

## Build and package

Start in the CMD Tool repository root. Each Maven override takes an **absolute directory path**. The brand directory contains `branding.json` and the artwork, the distribution directory contains `distribution.json`, and the configuration directory contains `authenticator.json`. Build each customer with `clean` to clear the previous resources.

The [Example Bank distribution](examples/distribution.json) locks profile selection. Put a valid PowerAuth 4 deployment profile in `$HOME/example-bank/authenticator.json` or change the configuration directory below. Keep customer deployment files outside the repository.

```sh
module="$PWD/powerauth-desktop-authenticator"
mvn -pl powerauth-desktop-authenticator -am clean verify \
    -Dbranding.dir="$module/examples/branding" \
    -Ddistribution.dir="$module/examples" \
    -Dconfig.dir="$HOME/example-bank"
cd "$module"
./packaging/assets.sh
```

To use the profile chooser, copy `distribution.json` into a separate directory, set `lockedProfile` to `false`, point `-Ddistribution.dir` to that directory and omit `-Dconfig.dir`. The default Wultra distribution already uses the chooser. The Example Bank distribution allows remote removal. If you copied an earlier profile, set `features.removeActivation` to `true` or omit it to show **Remove activation**. To preserve the packaged identity, omit the deployment’s `branding` and `applicationName` fields unless you need overrides.

Packaging uses the module’s `target/wultra-authenticator.jar` and `target/lib`. On macOS, continue from the module directory with Xcode Command Line Tools installed.

```sh
./packaging/macos.sh --browser-links
```

The macOS script uses the packaged display name for the application, menu and file chooser. Use a filename-compatible name starting with a letter or digit. The script reads the publisher and package identifier from the JAR. The JAR supplies the displayed app version. Set `MAC_BUILD_NUMBER` independently for the macOS build number. The script creates an ad hoc signed image for local testing.

## Desktop assets

`./packaging/assets.sh` exports `app.ico`, `app.icns`, a Linux PNG and desktop entry, and applicable browser handoff files. The standard output is `target/branding`. The customer output is `target/branding-<packageId>`, for example `target/branding-com.example.bank.key`.

Use the generated icon and package identity in the Windows installer. On Linux, keep the exact generated desktop filename and match its absolute `Exec` and `Icon` paths. For the example customer the file is `com.example.bank.key.desktop` and the installation root is `/opt/com.example.bank.key/`. Linux desktops that group windows by `WM_CLASS` may group multiple customers under one icon because the Java main class is shared. Test side-by-side installations, launcher grouping and badge delivery on each target desktop. For the portable builds use the [packaging commands](README.md#package-windows-and-linux).

## Browser handoff

The portable Windows launcher and the Linux desktop entry use the packaged `linkScheme`. The [registration instructions](README.md#install-the-handler-once) apply to the currently signed-in user. `packaging/portable.sh` passes the validated scheme to the Windows compiler and exports the Linux metadata from the same JAR. An empty scheme or build-level opt-out produces no custom URI registration. An external profile may restrict receipt but cannot redirect a registered handler.

The macOS script requires `--browser-links` to enable the operation handler. The build must allow `browserLinks` and specify a custom scheme or at least one HTTPS domain. A profile can disable this handoff. Operations requiring proximity still require valid proof.

A development scheme such as `example-bank-key` yields `example-bank-key://operation?oid=…&potp=…` and a matching test HTML page. Use a different scheme for every installed variant. Custom schemes do not establish which website opened the app.

For associated HTTPS links, the macOS adapter accepts only `https://<exact-host>/operation?oid=…&potp=…` for the configured domains. An allowlist alone cannot establish domain ownership or arrange native routing. For HTTPS-only builds set `linkScheme` to an empty string. No browser demo is exported for HTTPS-only links, to avoid sending test codes to a web server.

When browser links are enabled and domains are configured, asset export writes an `associated-domains.entitlements` fragment. With an Apple team ID it also writes an `apple-app-site-association` template. Check the application identifier against the signed app, merge the entitlements into the signing pipeline and serve the reviewed association file on every domain. Test native handoff to the Java application on a signed build before rollout. The ad hoc test package cannot verify these associations.

## Release checks

- Replace the example contacts, artwork, domains, team ID and update URL. Test both languages and themes. Confirm that the real deployment hosts remain visible.
- Lock the production profile and set `DEBUG_ENABLED = false` in `BuildFeatures.java`. The lock controls profile selection. It does not authenticate a separate external profile. Protect the entire application and its embedded resources in the signing and distribution process.
- Sign each installer and update. Complete Developer ID signing and notarization for macOS. Verify the target hardware key stores, notification identity, browser routing, side-by-side installation and upgrade path on each supported platform.
