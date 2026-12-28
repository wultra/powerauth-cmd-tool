# Reviewing Wultra Authenticator 0.1.30

## Source review in 0.1.30

Start with the [package boundaries](#package-review) and each package’s `package-info.java`. Compare the launcher with the `desktop` and `links` packages before reviewing the formatting changes. The launcher retains the same entry point and preferences node. The packaging tools and preview remain outside the production source tree. Maven runs the deployment and branding checks in `BundledResourcesTest`.

To generate the application reference after the Maven build, run the following command with JDK 21 from the module directory.

```sh
javadoc -quiet -private -author -encoding UTF-8 -Xdoclint:all,-missing \
    -classpath 'target/lib/*' -sourcepath src/main/java \
    -d target/javadoc -subpackages com.wultra.authenticator
```

Search for `TODO(review)` in `src` and `packaging` when preparing a release. These comments identify decisions that need deployment policy, an upstream version check or a test on the target operating system.

## Maven module

The application inherits the repository parent and depends on the local `powerauth-java-cmd-lib` module without exclusions. The parent manages the versions of the library, Spring Boot and JUnit. The desktop application targets Java 21. Keep the parent version aligned with the sibling POM and update the numeric desktop version separately.

`FrameworkLoggingTest` verifies that Logback is the only SLF4J provider and that `logback.xml` turns off framework logging. The opt-in diagnostic window has a separate capture policy.

## Windows launcher in 0.1.28

The Windows x64 launcher uses Clang and LLVM with explicit Win32 imports. Review the [build and installer checks](packaging/windows/README.md) and test launch, registration, handoff and removal on a Windows desktop. With browser links disabled the compiler removes registry and shell calls.

## Reviewing dependency updates

1. Inspect the resolved runtime JARs after a clean Maven build. Review each new version, embedded component, license choice and notice using [licenses/README.md](licenses/README.md).
2. Update [the inventory](licenses/runtime-libraries.tsv) only after review. Record the exact filename, license and SHA-256 for each external dependency. The six first-party inputs use the marker `Maven` so locally built snapshots can change. Their resolved paths stay in `target/wultra-classpath.txt` and must never be shipped.
3. Run `sh packaging/verify-runtime.sh` from this module directory. Verify rejection after adding an unexpected JAR or changing a copy of a JAR in a disposable staging directory. Review provider signatures, upstream notices and the signed distribution separately.

## PIN dialog feedback in 0.1.27

For approval, changing the password and removing the activation, check a denied attempt on a test activation that still has retries available. The dialog should show one inline error and the refreshed attempt count. Cancel and wait for an automatic inbox poll, then refresh manually. Neither should replay the denial as a toast. A failed status check or an exhausted attempt count must still surface when the dialog closes.

## Native installers and first paint in 0.1.26

1. Run the package verification commands for [Windows](packaging/windows/README.md) and [Linux](packaging/linux/README.md). Test clean install and removal on a disposable desktop. Verify the browser opens the correct handler before and after a reboot, then stops targeting the app after uninstall. Keep any unrelated default handler intact.
2. Reopen the app with the same test profile and confirm the existing activation survives removal and reinstallation. A portable desktop shortcut should be unregistered before this test.
3. Check both themes on each desktop. Open the approval, rejection, password change, removal, help, warning and debug dialogs. Check the first visible frame including the title bar. Verify that native file pickers still have native styling.
4. Sign and verify all distributable packages in the release environment. The local packages are test builds.

## Windows and Linux handoff in 0.1.25

1. Build on Windows and Linux with local sockets enabled. Run the tests in [the packaging instructions](README.md#package-windows-and-linux) and check `PortableLinksTest` on each target. Confirm the application starts after a forced exit, profile cancellation and unsupported local sockets.
2. Follow [the handler installation steps](README.md#install-the-handler-once) from a directory containing spaces. Test the supplied page first with a synthetic ID and then on a test deployment. Try a cold launch, a running minimized app, the profile chooser, a warning screen, an open PIN dialog, a duplicate, a late link and an unrelated operation. Verify that only a matching request is selected and that nothing is automatically approved.
3. Confirm an explicit opt-out at build time or in the profile. Check ordinary logs for secrets, then enable unmasked logging with synthetic data to inspect receipt, matching and expiry. The OS passes the URI to its handler in the initial command line. Review local process telemetry before rollout.
4. Check Windows DWM and Linux window manager theme hints, file picker cancellation, desktop badges, notifications and key storage with an actual device. Unregister and confirm the remaining desktop defaults and activation are unchanged.

## Example Bank Key in 0.1.24

1. Confirm that the example distribution allows **Remove activation** on an active device. A deployment with `features.removeActivation` set to `false` still hides the button and blocks the action.
2. Check the circled information icon beside the product name in both themes. Hover or use a screen reader to verify the localized Help label. Builds without support or update details should leave no gap.

## Customer deployments in 0.1.23

1. Compare [the customer distribution example](examples/distribution.json) with [the default](src/main/resources/distribution.json). Check `powerauth/DistributionConfig` and `powerauth/Config` for the build and deployment boundary. A locked profile must reject external files, including when the bundled profile is invalid.
2. Follow `Authenticator` into `DesktopView`, `HelpDialog`, `Controller` and `DesktopAlerts`. Check language and theme preferences, localized Help links and disabled features after language changes, when queued links arrive and on blocked device recovery.
3. Review `storage/VaultIdentity` with two separate customer builds against the same test server. Keep the Wultra namespace unchanged for upgrades. Confirm separate record directories, OS key names and preferences across namespaces.
4. Check the generated desktop file, app ID, notification helper, scheme and browser demo against the same JAR. Verify that HTTPS link checks reject unlisted hosts and unsupported paths.
5. TODO(review) Verify customer signing, association files, notification identity, native link delivery and OS key access on each supported target. Confirm the manual update URL and localized support contacts before distribution.

## Branding in 0.1.22

1. Start with [BRANDING.md](BRANDING.md). Compare the partial Example Bank overrides with the complete deployment example. A customer pack has no server configuration.
2. `branding/Palette` defines the profile keys and built-in colors. `powerauth/Config` overlays the selected deployment on the packaged brand. Confirm the deployment fingerprint still excludes branding and the labels used when creating OS storage entries never participate in key lookup or encryption.
3. `Authenticator` configures the native name before the toolkit starts, then applies the selected profile on the event thread. `ui/Tone` changes colors without recreating controls. `ui/BrandIcons` bounds packaged PNG decoding. `ui/BrandText` accepts only onboarding, recovery and empty inbox wording. English and Czech resource templates insert the product name as a literal argument.
4. `packaging/copy-branding.sh` lists the only allowed files. `packaging/BrandingTool.java` and `packaging/ExportIcon.java` turn the same inputs into the preview, desktop entry, icons and example browser page. Package and sign each customer build separately.
5. TODO(review) Before customer distribution, verify contrast and localized layout, choose unique native identifiers and link associations, check entitlement and storage isolation for side-by-side installations, and test notifications and upgrades on each target OS.

## Optional maximum length in 0.1.21

- `powerauth/Config` accepts an optional `passwordPolicy.maxLength` at least as large as the effective minimum. Equal limits allow fixed-length PINs. The complete example explicitly sets 64. The bundled template omits the field to retain the uncapped default.
- `core/PasswordPolicy` checks the full credential length in Unicode code points before the optional pattern checks. Surrounding whitespace counts toward the maximum because it is part of the credential. The minimum continues to exclude surrounding whitespace.
- `ui/I18n` selects a minimum, range or exact-length hint for setup and password changes. Tests cover invalid profiles, both length boundaries, localized feedback, rejection before client calls and continued use of existing credentials outside the new range.

## Deployment password policy in 0.1.20

- `powerauth/Config` validates the optional `passwordPolicy` object. Missing fields use `core/PasswordPolicy.DEFAULT`. The policy stays outside the registration identifier, so deployments can change the requirements for new credentials without reactivating.
- `Authenticator` passes the profile policy to `core/Controller`, which shares it with both forms through `Ui.State`. Check the setup and replacement paths in `DesktopView` and `PinPane`. Existing credentials remain valid for confirmation, approval, removal and the current password field.
- `ConfigTest` covers invalid and partial policies. `PasswordPolicyTest` covers the bounds, leading zeros and independent checks. `WorkflowTest` and `DesktopViewTest` exercise a custom numeric policy with simple checks disabled, including English and Czech hints.
- Review each distributed profile independently. An external profile replaces all bundled settings. These are local input checks and depend on distribution of trusted profiles.

## Local credential checks and operation feedback in 0.1.19

- `core/PasswordPolicy` checks new values. The UI shares one validator between activation and password changes. `core/Controller` enforces the same policy before validating the activation code or requesting status. The minimum uses Unicode code points and excludes surrounding whitespace. Exact confirmation and authentication use the original characters.
- `PasswordPolicyTest` covers supported characters, common PINs, sequences, repeated patterns and the local word list. `WorkflowTest` checks that rejection leaves client calls untouched, erases submitted arrays and preserves access with existing credentials. Review the minimum and the local list against the deployment's requirements.
- `ui/ToastLayer` draws a dismissible message over the header and content boundary. The controller still owns the notice lifetime. `DesktopViewTest` checks stable geometry, dismissal across polling and shared form validation. `OperationSelectionTest` checks the selected card colors in both themes.

## Desktop indicators in 0.1.18

- `Authenticator` enables desktop indicators for the client only. `desktop/DesktopAlerts` compares IDs from successful active snapshots in memory. `DesktopAlertsTest` covers initial synchronization, same-count replacement, language changes, batches, outages and reset. The notification adapters receive only application-owned text.
- `desktop/IconBadge` uses Java Taskbar for macOS and Windows. `desktop/LinuxLauncher` uses a persistent private connection for compatible Linux launchers. `LinuxLauncherTest` exercises a simulated session bus. See [desktop setup](README.md#desktop-badges-and-notifications) for the launcher file and fallback behavior.
- `packaging/Notifications.m` uses the app's macOS bundle identity and keeps one generic notification. [The native test](packaging/test/NotificationsTest.m) uses a simulated permission prompt. Verify real delivery on the signed distribution build. Test Windows notification policies and Linux desktop configurations separately.

## Device management and pending count in 0.1.17

- `ui/OperationsPane` draws the count badge for nonempty lists. `ui/PinPane` uses the same modal state machine for all three credential prompts. `DesktopViewTest` checks exact matching, field clearing, retry eligibility and cancellation.
- `core/Controller.deviceAction` checks registration identity and status before removal or password change. A verified denial can reopen input only for the corresponding action. `WorkflowTest` covers blocked registrations, status failures, and lost responses.
- `powerauth/CmdSession` uses CMD’s `ChangePasswordStep` for `POST /pa/v4/password/change`. The client persists the advanced counter before sending the request. CMD processes the authenticated response and protects the replacement knowledge key under the new password. If this local write fails, the client retains the pending save in memory and retries the write before the next status request.
- `ProtocolRoundTripTest` exercises both configured algorithms against the offline server, including restart, denial and interrupted changes. Verify the deployed server’s response codes and recovery procedures before release.

## Dropdowns and polling in 0.1.16

- `ui/SelectorUI` gives the language and reason selectors a common appearance. It paints the current selection itself because Swing can replace the disabled text and background colors. The rest of the application keeps its existing look and feel. `SelectorUITest` checks the rendered colors and popup states. `DesktopViewTest` checks availability during refresh and activation.
- `powerauth/Config` and the bundled profile now default to a three-second delay between operation polls. `ConfigTest` checks both the default and an explicit five-second override. The [polling schedule](README.md#automatic-refresh-and-recovery) keeps the previous status checks and failure handling.

## Package review

Only `Authenticator` and its nested startup options belong at the root. The nine subpackages form an acyclic dependency graph. Window appearance belongs with other native desktop services. Browser delivery has its own lifecycle, including validation, queuing and local interprocess communication, so it lives in `links`. The [package guide](README.md#code-organization) describes each package’s role.

[ArchitectureTest](src/test/java/com/wultra/authenticator/ArchitectureTest.java) checks these direct dependencies in compiled code with `jdeps`.

| Package | Allowed application dependencies |
| --- | --- |
| `branding`, `core` and `diagnostics` | None |
| `ui` | `branding`, `core` and `diagnostics` |
| `network` | `core` and `diagnostics` |
| `storage` | `core` |
| `desktop` | `branding` and `core` |
| `links` | `core`, `diagnostics` and only `storage.PrivateDirectory` for the local endpoint |
| `powerauth` | `branding`, `core`, `network` and `storage` |

The test rejects additional root classes and dependencies back to the launcher. The desktop adapter can observe `core.Ui` snapshots and cannot reference `core.Controller` or `core.Ui.Actions`. Storage, networking and protocol adapters remain independent of the presentation contract. The core stays independent of Swing, networking and third-party libraries.

## Localization review

- `core.Language` loads the [English and Czech resources](src/main/resources/i18n) independently of the system language. `ui.I18n` tracks the language selected on the Swing event thread. See [Editing translations](README.md#editing-translations).
- Workflow notices, errors and approval restrictions carry stable keys. Changing languages can redraw a snapshot without rebuilding its business data. Profile errors interpolate only known field names and identifiers.
- `powerauth.MobileToken` marks fields that need a generated label or value. `ui.I18n` translates those parts only. A server title, label or value that happens to match a key stays unchanged. `LocalizationTest` and `MobileTokenTest` cover this boundary.
- The deployment profile, request headers, approval payloads and activation storage remain compatible with 0.1.14.

## Polling changes in 0.1.14

- `core/Controller` uses one polling deadline. Startup and manual refresh check status first. Once active, automatic refresh fetches the list alone. A denied list triggers one follow-up status check. A failed status check or an uncertain signed command requires a status check before the next list.
- `powerauth/Inbox` maps HTTP 401, 403 and a verified error envelope with HTTP 400 and `INVALID_ACTIVATION` to `Client.InboxAccessDenied`. Only 401 can trigger token replacement. `PowerAuthClient` flushes pending activation writes before a list-only request.
- `WorkflowTest` verifies call order, backoff, recovery and browser proof invalidation. `InboxTest` checks token handling and denial classification. No activation storage, PowerAuth protocol, configuration format or dependency changes are required from 0.1.13.

## Prior review from 0.1.13

1. `powerauth/Config` isolates the new vault format from earlier activations. `storage/RecordKey` selects a provider during setup and uses the authenticated record header when reopening. Inspect `HardwareVaultTest` for fallback, restart, tampering, interruption and key loss. `CmdSessionTest` checks that unavailable secure storage stops both HTTP paths.
2. `storage/MacSecureEnclave`, `storage/WindowsTpm` and `storage/LinuxTpm` implement the same wrapping interface. `LinuxSecretService` provides Linux fallback. Their tests exercise simulated providers. The macOS tests also exercise Security.framework with an ephemeral software key. Run the [native check](README.md#optional-native-storage-check) separately and validate actual signed applications.
3. `core/Controller` passes the protection level through the UI snapshot. `ui/DesktopView` renders the warning beside the profile name, and `ui/LanguageSelector` displays the configured languages in order. `DesktopViewTest` checks both labels, visibility and language selection.

## Prior review from 0.1.12

### Confirmation after a failed status check

[WorkflowTest](src/test/java/com/wultra/authenticator/core/WorkflowTest.java) contains the regression test `unverifiedStatusAfterConfirmationRequiresRefreshBeforeAnotherAttempt`. The client confirms an activation successfully, then receives an invalid status response. Previously the confirmation form could accept the same submission again.

In [Controller](src/main/java/com/wultra/authenticator/core/Controller.java), both confirmation paths now call `confirmAndRefresh`. A failed follow-up check marks the view offline and schedules another status check. Manual refresh also works. The test attempts another confirmation while offline and checks that the client received exactly one call. It then verifies recovery to the active inbox.

## Reading order

Source paths below are relative to [the application package](src/main/java/com/wultra/authenticator). The [tests](src/test/java/com/wultra/authenticator) mirror that layout.

| Start here | What to check | Related tests |
| --- | --- | --- |
| `Authenticator`, `core/Ui`, `core/Controller` | Swing renders snapshots. One worker owns the session. Manual refresh checks status first. Ordinary active polling only requests the list. | `ArchitectureTest`, `WorkflowTest` |
| `ui/OperationsPane`, `ui/DecisionPrompt`, `ui/RejectionDialog` | Selection follows the operation ID. A decision requires the original snapshot and link. A stale dialog cannot redirect a decision. | `DesktopViewTest`, `OperationsPaneTest` |
| `ui/PinPane` | A pending poll can finish while an attempt is queued. A retry requires an explicit denial for that attempt. A consumed link needs a fresh proof. | `DesktopViewTest`, `WorkflowTest` |
| `powerauth/CmdSession`, `powerauth/Inbox`, `storage/Vault` | Clear the CMD password fields and persist the advanced counter before sending a signed request. The client close methods now declare the underlying I/O exception. | `CmdSessionTest`, `ProtocolRoundTripTest`, `InboxTest`, `VaultTest` |
| `network/Transport`, `network/CmdHttpObserver`, `network/HttpTrace` | Both HTTP paths share service address validation and the body size limit. Filtered response tests exercise the production trace path. | `TransportTest`, `CmdHttpObserverTest`, `DiagnosticsTest`, `DebugPolicyTest` |

## Decisions and checks still open

Search for `TODO(review)` in `src/main` and `packaging`. Each marker sits near the relevant implementation.

- **Local reset.** The client forgets the in-memory activation even if the native provider refuses key removal after record deletion. `ProtocolRoundTripTest` covers this case. An orphaned credential may remain. Define the recovery procedure for denied native key deletion on each platform.
- **Retries.** Confirm the deployment policy for a server that omits the remaining attempt count. The client currently allows another manual attempt after an explicit denial when the count is unknown.
- **CMD upgrades.** Compare both activation layers with the upstream step. Review the scoped access to the private HTTP client and verify its restoration.
- **Desktop release.** Verify the warning slider with assistive technology, validate the domain-bound link handoff, disable diagnostics in the distribution build, and sign and notarize the final macOS bundle. The existing custom scheme is for testing.

## Reproduce the offline checks

With JDK 21, run from the CMD repository root. Once dependencies and plugins are cached, Maven can run with `-o`.

```sh
mvn -pl powerauth-desktop-authenticator -am clean verify
cd powerauth-desktop-authenticator
sh packaging/verify-runtime.sh
./preview/build.sh
```

For a restricted build, set `DEBUG_ENABLED` to `false` in a separate worktree and repeat the Maven command. The diagnostic viewer tests should be skipped and the policy tests should still run.

The [deployment checklist](README.md#before-production-deployment) covers the live server and native platform checks outside this offline review.
