# Activation data storage

The app stores each activation in `<profile-id>/activation.bin` under the [platform data directory](#how-the-file-key-is-protected). The profile ID depends on both service URLs, the SDK configuration and the shared secret algorithm. Keep the [storage namespace](BRANDING.md#distribution-settings) stable across upgrades.

## What `activation.bin` contains

- **Registration** — activation ID, protocol version, shared secret algorithm, authentication counter and counter data.
- **Device and server keys** — public keys for both parties and encrypted device private keys, including post-quantum keys where applicable.
- **PowerAuth credentials** — the possession key, the encrypted knowledge-factor key and its salt, plus keys for status verification, temporary key requests, encrypted exchanges and personalized data.
- **Operation polling** — the token ID and secret, once issued.

The file excludes the activation code, biometric factor key, temporary session keys, server responses and pending operations. The app fetches the current activation status and remaining attempts from the server. It saves language and theme preferences separately.

## How the PIN or password works

**The app does not store the PIN or password, its hash or the key derived from it.** The app uses it locally and never sends it to the server.

At activation, the [CMD library](../powerauth-java-cmd-lib/src/main/java/com/wultra/security/powerauth/lib/cmd/util/EncryptedStorageUtil.java) uses the PIN or password and a random 16-byte salt to derive a 128-bit AES key with PBKDF2-HMAC-SHA1 (10,000 iterations). It encrypts the knowledge-factor key with AES-CBC and saves the encrypted key and salt inside the activation record.

For approval, the app repeats the derivation to unlock the knowledge-factor key. It uses the possession and knowledge factors to compute an authentication code, which the server verifies. A successful password change replaces the knowledge-factor key and salt.

## How the file key is protected

**AES-256-GCM protects the activation data. The platform protects the AES key.** The app generates a random 256-bit file key independently of the PIN. This lets it check status and poll for operations without prompting for a password.

On all three platforms, the app keeps the AES file key in memory during the session and clears its cached copy when the session ends.

Each `activation.bin` contains an authenticated header, a fresh nonce, the encrypted payload and an authentication tag. With hardware protection, the header includes the wrapped or sealed AES key. With OS fallback, the app stores the key separately.

| Platform | Hardware protection for the AES key | OS fallback | Default data directory |
| --- | --- | --- | --- |
| macOS | Secure Enclave P-256 (ECIES) | Keychain (login by default) | `~/Library/Application Support/Wultra Authenticator/` |
| Windows | TPM RSA-2048 (OAEP-SHA256) | Current-user DPAPI (`key.dpapi`) | `%LOCALAPPDATA%\Wultra Authenticator\` |
| Linux | TPM 2.0 sealing | Desktop Secret Service | `$XDG_DATA_HOME/wultra-authenticator/` |

During setup, the app tests hardware protection first. If that fails, it tries an independent OS-protected file key. An amber triangle beside the environment indicates OS fallback. Setup stops if both providers fail.

**The app selects the provider only during setup.** Reopening an existing record requires its original provider and key. If the provider becomes unavailable, restore access to it. Switching providers requires a new activation.

### Hardware-backed protection

On **macOS**, the public key of a Secure Enclave P-256 key pair encrypts (wraps) the file key using ECIES. To reopen the record, the Secure Enclave uses its private key to unwrap the file key. The private key stays in the Secure Enclave.

On **Windows**, the Microsoft Platform Crypto Provider manages an RSA-2048 key pair for the current user and profile. The public key wraps the file key using RSA-OAEP with SHA-256. To reopen the record, Windows asks the Trusted Platform Module (TPM) to unwrap the file key using the matching non-exportable private key.

On **Linux**, the app uses TPM 2.0 to seal the file key and a profile identifier together under an elliptic-curve storage primary key. The header of `activation.bin` contains the sealed object. To reopen the record, the app recreates the same primary key on the original TPM, loads the object and asks the TPM to unseal it. The app checks the profile identifier before using the file key.

### OS-protected fallback

On **macOS**, the app stores the AES file key in the user’s default Keychain, usually the login Keychain. It uses a generic password item with iCloud synchronization disabled. To reopen the record, the app looks up the key using `<storageNamespace>.activation` as the service and the profile ID as the account. A bare JAR or ad hoc macOS build may use Keychain even on supported hardware.

On **Windows**, the app uses the Data Protection API (DPAPI) to encrypt the file key for the current Windows user. It saves the encrypted key in `key.dpapi` alongside `activation.bin`. To reopen the record, the app asks DPAPI to decrypt the key under the same user account. Both calls supply the app’s data directory name and the profile ID as additional entropy.

On **Linux**, the app passes the Base64-encoded file key to `secret-tool` through standard input. The desktop Secret Service stores it in the user’s default collection. To reopen the record, the app looks up the secret by application (`<storageNamespace>.activation`) and profile ID, then decodes the key. Encryption at rest depends on the desktop keyring.

## Linux desktop

Run as the signed-in desktop user. The default data root is `~/.local/share` when `XDG_DATA_HOME` is unset or relative.

- TPM support requires `tpm2-tools` in `/usr/bin`, access to `/dev/tpmrm0`, an ECC storage primary and an owner hierarchy usable without a password. File permissions control access to the sealed record on that device. Clearing the TPM may invalidate it.
- Fallback requires `/usr/bin/secret-tool` (`libsecret-tools` on Debian or Ubuntu) and an unlocked, persistent Secret Service collection on the session bus. Verify that the desktop keyring encrypts its storage.

## Removing an activation or uninstalling the app

| Action | Server registration | Local activation data |
| --- | --- | --- |
| **Remove activation** with your PIN or password | The server verifies the request and revokes the activation. | The app clears the record after the server confirms the matching activation ID. |
| **Start new activation… → Remove locally** | Unchanged. | The app verifies that the same device is still blocked, then clears its record. |
| **Activate again** after remote removal | Already revoked. | The record remains until you choose **Activate again**. |
| Uninstall the app | Unchanged. | The activation, keys and preferences remain. Use **Remove activation** before uninstalling to revoke access. |

Local cleanup deletes the profile’s `activation.bin`, clears the cached AES key and requests deletion of the platform wrapping key or OS credential. If the OS refuses that request, a credential can remain. On Linux with TPM protection, the sealed key is part of the deleted file. Cleanup leaves the profile directory, `activation.lock`, preferences and other profiles intact.

## If a save fails

If a local write fails, closing the app retries the save without repeating a server request. If the retry fails, choose **Keep open**, restore storage access and select **Refresh**. **Quit without saving** can lose the activation or the latest password change.
