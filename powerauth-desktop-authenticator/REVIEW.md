# Desktop Authenticator review guide

Use the [quick start](README.md#quick-start) to run the client. This guide covers source builds, code review and checks that need a real deployment or signed application.

## Build from source

Use JDK 21 and Maven 3.9. Run from the **CMD repository root**. The [desktop POM](pom.xml) takes the numeric part of the reactor version for the JAR manifest, request headers and installers. For a separate desktop release, pass `-Ddesktop.version=X.Y.Z` to Maven. Maven skips deployment of the desktop artifact.

```sh
mvn -pl powerauth-desktop-authenticator -am clean verify
cd powerauth-desktop-authenticator
sh packaging/verify-runtime.sh
./preview/build.sh
```

The desktop tests use synthetic credentials, temporary storage and local test services. Once Maven dependencies and plugins are cached, add `-o` for an offline build. Windows and Linux handoff tests need local socket access.

<details>
<summary>Resolve missing Wultra snapshots</summary>

If your Maven repositories lack the required snapshots, check out matching revisions of [powerauth-crypto](https://github.com/wultra/powerauth-crypto), [java-core](https://github.com/wultra/java-core) and [powerauth-restful-integration](https://github.com/wultra/powerauth-restful-integration) beside this repository. Check versions against the [parent POM](../pom.xml). Run from the **CMD repository root** before repeating the build above.

```sh
mvn -f ../powerauth-crypto/pom.xml -Dmaven.test.skip=true -Dmaven.javadoc.skip=true install
mvn -f ../java-core/pom.xml -pl bom,rest-client-base -am -Dmaven.test.skip=true -Dmaven.javadoc.skip=true install
mvn -f ../powerauth-restful-integration/pom.xml -pl powerauth-restful-model -am -Dmaven.test.skip=true -Dmaven.javadoc.skip=true install
```

</details>

## Code organization

Start at [Authenticator](src/main/java/com/wultra/authenticator/Authenticator.java), which loads the distribution and deployment profile and connects the application packages. The [tests](src/test/java/com/wultra/authenticator) mirror the [source tree](src/main/java/com/wultra/authenticator). `ArchitectureTest` uses `jdeps` to enforce package boundaries.

| Package | What to check | Start with |
| --- | --- | --- |
| `core` | One worker owns the session. Polls, retries and decisions respect the current registration and operation | `WorkflowTest` |
| `ui` | Swing renders snapshots. A stale selection or dialog cannot redirect a decision | `DesktopViewTest`, `OperationsPaneTest` |
| `branding` | Names, colors, assets and localized support resources load from the intended build | `BundledResourcesTest`, `BrandTextTest` |
| `powerauth` | CMD steps, server model mapping, token reuse and signed requests preserve the original operation data | `ProtocolRoundTripTest`, `OperationsClientTest` |
| `network` | Requests use validated endpoints, response limits and scoped diagnostics | `TransportTest`, `CmdHttpObserverTest` |
| `storage` | Keys remain bound to the profile. The advanced counter is persisted before a signed decision | `HardwareVaultTest`, `CmdSessionTest` |
| `links` | URI validation, cold start and handoff preserve one short-lived proof | `OperationLinksTest`, `PortableLinksTest` |
| `desktop` | Native appearance, badges and notifications observe pending operations without issuing decisions | `DesktopAlertsTest` |
| `diagnostics` | Capture starts off. Console and viewer permissions remain independent | `DiagnosticsTest`, `DebugPolicyTest` |

### PowerAuth CMD integration

[CmdSession](src/main/java/com/wultra/authenticator/powerauth/CmdSession.java) uses the library’s [PrepareActivationStep](../powerauth-java-cmd-lib/src/main/java/com/wultra/security/powerauth/lib/cmd/steps/PrepareActivationStep.java). The shared [AbstractActivationStep](../powerauth-java-cmd-lib/src/main/java/com/wultra/security/powerauth/lib/cmd/steps/base/AbstractActivationStep.java) assembles both activation layers. Its `decorateEncryptor` hook returns each encryptor unchanged by default.

[EncryptedSteps](src/main/java/com/wultra/authenticator/powerauth/EncryptedSteps.java) uses that hook to trace the inner and outer JSON with the same wrapper used for other encrypted payloads. Check both supported algorithms with tracing off and on. Capturing a request must never cause a second encryption or submission.

- `TemporaryKeys` caches one verified key in memory per session, scoped to the enrollment service, application key, activation ID and algorithm. A request within ten seconds of expiry fetches a replacement. Each request gets a fresh encryptor.
- `CmdHttpObserver` temporarily accesses `DefaultRestClient.webClient` for the keystore request. On dependency upgrades, check for a public replacement and verify restoration on failure. If interception fails, CMD uses its defaults and the trace may show reconstructed JSON without response headers.
- For linked approvals, verify the signed `proximityCheck` includes the OTP, `DEEPLINK` type and both timestamps. The client needs a fresh authenticated status time sample. A consumed or expired proof requires another link.
- The vault protects data at rest. The running JVM handles unlocked state. Clear password arrays and CMD fields promptly. CMD APIs that require immutable strings can leave copies in memory.

### Editing translations

Edit the UTF-8 [resource bundles](src/main/resources/i18n) together. Preserve numbered `MessageFormat` arguments. To add a language, register its tag in [Language](src/main/java/com/wultra/authenticator/core/Language.java), add `messages_<tag>.properties` and set `language.name` in that language. Include the tag in any explicit profile list. Run `LocalizationTest` and check the rebuilt preview. Server text must remain unchanged even when it matches a translation key.

## Review runtime dependencies

1. Inspect `target/lib` after a clean build. Review each changed JAR, embedded native library, license option and required attribution. Keep the CMD dependency intact. Check Logback and Jakarta Annotations under EPL 2.0. Review the bundled OpenJDK runtime and OS components separately.
2. Update the [runtime inventory](packaging/runtime-libraries.tsv) only after review. Record the filename, license and SHA-256 for each external JAR. The `Maven` marker identifies first-party artifacts checked against the build inputs, including the sibling CMD library.
3. Run `sh packaging/verify-runtime.sh` from this module before packaging. Keep the sibling build and Maven inputs available. In a disposable copy of `target/lib`, verify that the script rejects an unexpected or modified JAR by passing that directory as its argument.
4. Check that native packages include the [repository license](../LICENSE.txt), runtime inventory and [third-party notices](packaging/notices/THIRD-PARTY.md). Update the notices and source links with dependency changes. Preserve upstream notices in the JARs. Verify any additional redistribution obligations and keep build-machine paths out of packages.

`FrameworkLoggingTest` verifies that Logback is the only SLF4J provider and that framework logging stays off. Review the [diagnostic settings](README.md#debug-a-request) independently.

## Native checks

Run the applicable checks from this module after Maven verification. The optional storage check creates, reopens and removes a synthetic profile using the current OS account. It reports `HARDWARE` or `OPERATING_SYSTEM`. Test the final signed application separately because its entitlements can differ from the JDK launcher’s.

```sh
java -cp target/wultra-authenticator.jar packaging/CheckStorage.java --native
```

| Target | Additional checks |
| --- | --- |
| macOS | Compile the mock notification test below. Test Keychain access groups, native alerts and Dock badges in the signed bundle |
| Windows | Run `cc -std=c17 packaging/windows/link_test.c -o target/link-test && ./target/link-test` on a build host with a C compiler, then the [installer tests](packaging/windows/README.md) |
| Linux | Run `./packaging/linux/test.sh` and the [package tests](packaging/linux/README.md). Check TPM and Secret Service access in the [desktop session](Activation-Data-Storage.md#linux-desktop) |

```sh
xcrun clang -Wall -Werror -fobjc-arc -mmacosx-version-min=11.0 \
    -framework Foundation -framework UserNotifications \
    packaging/test/NotificationsTest.m -o target/test-center
target/test-center
```

## Before production deployment

Search `src/main` and `packaging` for `TODO(review)`. Use an isolated test deployment and the final branded build for these checks.

- **Configuration** — Verify the [customer identity and restrictions](BRANDING.md#release-checks), trusted hosts, locked profile behavior and disabled features. Set `DEBUG_ENABLED` to `false`, rebuild and confirm `DebugPolicyTest` passes and diagnostic launch options are rejected.
- **Registration** — Test automatic and external commit, restart, block, unblock, remote removal and local reset. After a lost confirmation response, verify that refresh checks status before another attempt. Define recovery for an OS key that could not be deleted.
- **Decisions** — Check changed or expired requests, warnings, denial, exhausted retries and connectivity loss. A retryable denial should appear once in the dialog. Agree on a retry policy when the server omits the remaining count.
- **Browser links** — Try [the sample page](README.md#try-the-handoff) with the app closed, minimized and awaiting a PIN. Test stale, duplicate and unrelated links. Check competing handlers, process telemetry and the domain association for signed deployments. A custom scheme alone does not authenticate the website or prove proximity.
- **Desktop behavior** — Check both themes, native title bars, file pickers, localized help, keyboard and screen reader access to sliders, notification permissions and badges. Verify the protection indicator and reopen existing records after a signed upgrade.
- **Distribution** — Test installation, reboot, upgrade, removal and reinstallation on each target. Confirm uninstall removes the handler, preserves unrelated defaults and leaves user activation data intact. Sign distributable packages and notarize the macOS app.
