# OAuth token storage

| Machine | Where tokens are kept |
|---|---|
| Mac with `trust_tier = "personal"` and `headless = false` | Login keychain, one item, service `io.permissionlabs.mcpgear.oauth` |
| Everything else: Linux, `headless = true`, `dev-headless`, `ci` | `~/.local/state/mcpgear/oauth-tokens.json`, mode `0600` (unchanged) |

There is no setting for this. Once a Mac has moved its tokens, `oauth-tokens.json` holds only a
marker, and `mcpgear` refuses to write tokens to a file again even if `machine.toml` changes. To
start over with a file on a headless Mac, delete `oauth-tokens.json` and log in again.

`mcpgear doctor` shows the store, its state and the binary protection. It never opens a dialog.

## When macOS asks you something

| Event | Dialog |
|---|---|
| Tool calls, token refresh, daemon restart, reboot | None |
| First start of a version with keychain storage (tokens move over) | None |
| Login, removal, revocation | None from the keychain. `auth login` keeps its Touch ID check |
| After installing another build of `mcpgear` | One, when you run `mcpgear auth unlock` |
| Keychain locked | One, when you run `mcpgear auth unlock` in a desktop session |

Only `mcpgear auth unlock` can open a keychain dialog. The daemon and all other commands fail
instead: `mcpgear call` exits with 4 and names the command to run. In the dialog, enter your login
password and choose **Allow**. `mcpgear` then saves the tokens again under the new build, so
**Always Allow** is not needed.

## Access control

`mcpgear` uses the file-based login keychain through the `SecKeychain` API. An item can be decrypted
without a prompt only by the program that created it. The Data Protection keychain would need an
entitlement from a provisioning profile, which an ad hoc signed command line tool cannot have.

Measured on macOS 27.2 with a temporary keychain and dialogs disabled:

| Attempt by another process of the same user | Result |
|---|---|
| Read the item from a binary with a different signature | Refused |
| Read the item from an updated `mcpgear` (ad hoc signature) | Refused until approved |
| Read the item from a byte-identical copy of the same binary | Allowed (it is the same program) |
| List item names | Allowed, also while locked. Names contain no secret |
| Overwrite or delete the item | **Allowed** |
| Load a library with `DYLD_INSERT_LIBRARIES` into a plain ad hoc binary and read the item | **Allowed** |
| The same against `mcpgear` built from this repository | Ignored |

Two design choices follow from this table:

- **The binary must reject foreign code.** `crates/cli/build.rs` adds a `__RESTRICT` section, so
  every build ignores injected libraries. [`scripts/sign-macos.sh`](../scripts/sign-macos.sh) adds
  the hardened runtime, which macOS also uses to refuse debuggers. Without it, a process that may
  use developer tools could attach to `mcpgear`. Debugger access was not measured.
- **Every save creates a new item.** Another process could replace the item with one that everybody
  may read. `mcpgear` never writes into an existing item, so new tokens cannot land there.

The whole record is in the keychain, including the token endpoint. If the endpoint were in a file,
an edit could send the refresh token to another server.

## Saving, moving and crashes

All steps run under the existing `oauth-tokens.lock` file lock.

1. Create a new item with the next revision number and read it back.
2. Replace `oauth-tokens.json` with a marker that holds the revision.
3. Delete older items.

| Interrupted | Next start |
|---|---|
| Before 1 completes | The previous item, or the plaintext file, is still in charge |
| Between 1 and 2 | The highest revision wins. A plaintext file is merged and emptied before any token is used |
| Between 2 and 3 | Older revisions are ignored and deleted by the next save |

- **Moving from the file** happens when the daemon starts, or with the first command that needs
  tokens. If the keychain cannot be written, the file stays as it was and its tokens are not used.
- **An older daemon that is still running blocks the move.** It could be waiting for a new refresh
  token and would lose it. Restart the daemon after an update.
- **A refresh that cannot be saved** (the keychain locked during the request) stays in the daemon's
  memory and is saved before the next use. It is lost if the daemon stops first, and then a new
  login is needed.
- **Going back to an older version:** it reads the marker as an empty store and asks for a login.
  That login is written to the plaintext file. After updating again, the newer record of each login
  wins, and the file is emptied.
- Tokens that were once in the file can remain in Time Machine backups and APFS snapshots. Where the
  server rotates refresh tokens, the next refresh replaces them. Otherwise revoke and log in again.

## Locked or missing keychain

`mcpgear` reports an error and never falls back to a file. The login keychain normally stays
unlocked from login until logout, including while the screen is locked. A session without a desktop
login, such as SSH, can find it locked. Run `security unlock-keychain` there, or set
`headless = true` before the first login if nobody uses the desktop of that Mac.

## What it does not stop

The keychain protects the tokens from being copied. It does not decide who may use `mcpgear`.

- **Any process of the same user can still call tools** through `data.sock`, with the policy that
  applies to every caller. It cannot take the token to another machine, use it after the daemon
  stops, or reach endpoints that `mcpgear` does not expose.
- Such a process can delete the token item or the marker (forcing a login), replace the `mcpgear`
  binary on disk, or show a convincing dialog. Do not approve an unlock you did not start.
- Static `keychain://` secrets are read with `/usr/bin/security` and are not covered by this page.

### Before you enable tools that save without confirmation

For a server whose tools write immediately, such as an internal admin tool that assigns requests,
records contacts or records past stays, these risks remain after the move:

- An unattended agent, or a script that an agent was tricked into running, can make those writes in
  your name. The server sees the same connection and cannot tell it from you.
- Wrong or misleading records are possible up to the limits that the server enforces. Values that
  tools return can be read the same way.
- The audit log records the caller process, which helps to find the cause afterwards. It does not
  prevent a write.

Options, none of which is enabled by default:

| Option | Effect | Cost |
|---|---|---|
| Keep immediate writes off for this connection on the server | Writes stay requests that you confirm on the server | You confirm each one |
| `tools.confirm` for those tools | Each call needs `mcpgear approve` and Touch ID | One approval per call. Works with `mcpgear call`; the native proxy refuses confirm tools |
| `tools.deny` for those tools | They cannot be called through `mcpgear` | No use from agents on this machine |
| Limits and undo on the server | Bounds the damage | Server work |
| Run unattended agents as another macOS user | They cannot reach `data.sock` | A second account to maintain |
