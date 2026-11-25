# IPasswrd

A local password manager for Windows with end-to-end encryption, browser autofill, passkeys and a built-in TOTP authenticator. There is no IPasswrd server: the vault stays on the device, and optional sync moves only the encrypted file through the user's own iCloud Drive or Google Drive.

**Download (Windows):** https://yoyoloxxx.github.io/ipasswrd/

## What it does

- Encrypted vault (Argon2id + AES-256-GCM)
- Desktop GUI (Avalonia)
- Browser autofill via a bundled extension (passwords, cards, forms, several accounts per site)
- Passkeys
- Built-in TOTP authenticator
- Breach check against Have I Been Pwned (k-anonymity)
- Password generator
- Windows Hello quick unlock (TPM-backed)
- Optional sync of the encrypted vault file through the user's iCloud Drive or Google Drive
- In-memory key protection and anti-screenshot mode
- Automatic updates from GitHub Releases

## How it works

The vault is the source of truth. A master password derives a key-encryption key; a random data-encryption key wraps every record. Changing the master password re-wraps the DEK and does not re-encrypt records.

```mermaid
flowchart LR
  MP[Master password] --> KDF["Argon2id (salt, params)"]
  KDF --> KEK[KEK]
  DEK[Random 32-byte DEK] --> WRAP["AES-256-GCM wrap"]
  KEK --> WRAP
  WRAP --> WK[wrappedKey]
  ITEM[Item JSON] --> REC["AES-256-GCM record"]
  DEK --> REC
  REC --> FILE[vault.ipvault]
```

AAD binds each record to its id, so swapped or reordered ciphertexts fail authentication. At runtime the unwrapped DEK is shielded with `CryptProtectMemory` and wiped on lock.

| Concern | Choice |
|---|---|
| Key derivation | Argon2id, m=64 MiB, t=3, p=1 (`Konscious.Security.Cryptography.Argon2`) |
| Authenticated encryption | AES-256-GCM, random 96-bit nonce per encryption |
| Randomness | `RandomNumberGenerator` for salts, nonces and the DEK |

Apple Passwords and Google Credential Manager are used for import and, on their platforms, as a mirror so OS-native autofill keeps working.

## Stack

C# / .NET 10 — `IPasswrd.Core` is a UI-free library shared by every client. Avalonia on Windows, .NET MAUI for Android and iOS (in progress). An executable Python spec of the same crypto scheme lives in `reference/`.

```
core/       Encrypted-vault engine
windows/    Avalonia app, native-messaging host, browser extension, installers
mobile/     Android + iOS (MAUI) and the iOS AutoFill extension
docs/       Download page and privacy policy (GitHub Pages)
tests/      xUnit suite for the security core
tools/      Dev CLI, import checker, packaging scripts
reference/  Python spec of the crypto scheme
```

## Quick start

Requires the .NET 10 SDK.

```bash
dotnet test                      # build and run the security-core tests
dotnet build core/IPasswrd.Core
dotnet test  tests/IPasswrd.Core.Tests

cd reference && python3 test_vault_reference.py
```

Windows packaging is in `windows/`: `publish-installer.cmd <version>` builds the Velopack installer, `upload-release.cmd <version>` publishes it to GitHub Releases.

Dev CLI (`tools/IPasswrd.Cli`):

```bash
ipasswrd init
ipasswrd add [card|note|doc]
ipasswrd list
ipasswrd get  <id|title>
ipasswrd gen  [length]
ipasswrd totp <id|title>
ipasswrd audit
ipasswrd import <file>           # Chrome / Edge / Yandex / Kaspersky
```

Default vault path: `%LOCALAPPDATA%\IPasswrd\vault.ipvault` (override with `IPASSWRD_VAULT`).

## Status

The Windows app has shipped. Android and iOS apps are in progress on the same core. A later step is a shared-clipboard rework, then macOS.

The core scheme is pinned by tests for round-trip, wrong-password rejection, tamper detection, master-password change, record-to-id binding, per-vault salt, per-record nonce, and delete-tombstoning (`tests/IPasswrd.Core.Tests` and `reference/`). See `SECURITY.md` for the threat model: the vault is protected at rest and in the sync channel; a compromised unlocked device is out of scope.
