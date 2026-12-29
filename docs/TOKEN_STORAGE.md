# OAuth token storage

| Machine | Where tokens are kept |
|---|---|
| Mac with `trust_tier = "personal"` and `headless = false` | Login keychain, one item, service `io.permissionlabs.mcpgear.oauth` |
| Everything else: Linux, `headless = true`, `dev-headless`, `ci` | `~/.local/state/mcpgear/oauth-tokens.json`, mode `0600` (unchanged) |

There is no setting for this. The keychain is always `~/Library/Keychains/login.keychain-db`, even
if another keychain is the default. Once a Mac has moved its tokens, `oauth-tokens.json` holds only a
marker. While that marker exists, `mcpgear` does not write tokens to the file, whatever
`machine.toml` says.

`mcpgear doctor` shows the store, its state and the binary protection. It never opens a dialog.

## Installing and updating

Run one command after you install or update `mcpgear` on such a Mac:

```bash
mcpgear auth unlock
```

It works in any order and may be repeated. It unlocks the keychain if needed, stops a daemon of the
previous build, takes the tokens over and saves them under the new build. The daemon starts again
with the next call, or restart it yourself if you use `MCPGEAR_NO_AUTOSTART=1`.

The first version with keychain storage also moves the tokens without this command if its daemon
starts while no older daemon is running.

## When macOS asks you something

| Event | Dialog |
|---|---|
| Tool calls, token refresh, daemon restart, reboot | None |
| Moving the tokens from the file to an unlocked keychain | None |
| Login, removal, revocation | None from the keychain. `auth login` keeps its Touch ID check |
| After installing another build of `mcpgear` | One, when you run `mcpgear auth unlock` |
| Keychain locked | One for the keychain password, when you run `mcpgear auth unlock` in a desktop session. Another may follow after an update |

Only `mcpgear auth unlock` can open a keychain dialog. The daemon and all other commands fail
instead: `mcpgear call` exits with 4 and names the command to run. In the approval dialog, enter your
login password and choose **Allow**. `mcpgear` then saves the tokens again under the new build, so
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
- **A running daemon blocks a move or takeover.** It could be waiting for a new refresh token and
  would lose it. `mcpgear auth unlock` stops it first. A stopping daemon starts no new refresh, waits
  up to 18 seconds for one in flight and saves the result before it gives up its lock. It accepts no
  calls in that time. A new call waits for the lock and then starts the next daemon. Version 0.3.3
  does not wait, so stopping it during a refresh can cost that one login.
- **A refresh that cannot be saved** (the keychain locked during the request) stays in the daemon's
  memory. The daemon tries again every 30 seconds and before the next use, and does not exit for
  being idle until it succeeds. If the daemon is stopped while the keychain is still locked, that
  login is lost. It never replaces a login or a revocation that happened in the meantime.
- **Going back to an older version:** it reads the marker as an empty store and asks for a login.
  That login is written to the plaintext file. After updating again, the newer record of each login
  wins, and the file is emptied. A login that you revoked with the older version can come back this
  way. Revoke it again.
- Tokens that were once in the file can remain in Time Machine backups and APFS snapshots. Where the
  server rotates refresh tokens, the next refresh replaces them. Otherwise revoke and log in again.

## When the keychain or the tokens are not usable

`mcpgear` reports an error and does not fall back to a file. Servers without OAuth keep working.

- **Locked.** The login keychain normally stays unlocked from login until logout, including while the
  screen is locked. A session without a desktop login, such as SSH, can find it locked. Run
  `security unlock-keychain login.keychain-db` there, or set `headless = true` before the first login
  if nobody uses the desktop of that Mac.
- **The saved item is missing,** for example after the login keychain was replaced. `mcpgear` stops
  instead of treating this as "no logins", because the next save would drop all of them. Restore the
  keychain, or start over.
- **The state directory was moved or renamed.** The item belongs to its old path. Move the directory
  back. The error says so if the keychain has tokens for another state directory.
- **`oauth-tokens.json` is damaged, but the tokens are still in the keychain.** Do not delete the
  file. Replace its content with this marker, and the newest item is used again:

  ```json
  {"schema_version":2,"families":{},"keychain":{"revision":0,"has_item":true}}
  ```
- **The item is damaged, or the file is and the keychain has no tokens.** The error shows only the
  position, not the content. Restore it, or start over.
- **The daemon started with `headless = true`,** which was turned off later. Run
  `mcpgear auth unlock`, which restarts it.

To start over, delete `oauth-tokens.json` in `~/.local/state/mcpgear` and log in to each server
again. The next login also deletes the old item. To delete it yourself, repeat this until it finds
nothing:

```bash
security delete-generic-password -s io.permissionlabs.mcpgear.oauth
```

## What it does not stop

The keychain protects the tokens from being copied. It does not decide who may use `mcpgear`.

- **Any process of the same user can still call tools** through `data.sock`, with the policy that
  applies to every caller. It cannot take the token to another machine, use it after the daemon
  stops, or reach endpoints that `mcpgear` does not expose.
- Such a process can delete the token item or the marker (forcing a login), replace the `mcpgear`
  binary on disk, or show a convincing dialog. Do not approve an unlock you did not start.
- `mcpgear` turns off its own core dumps. It cannot prevent another tool with debugging rights from
  reading the memory of a binary that is not signed with the hardened runtime.
- The check for a running daemon covers the daemon of the same `MCPGEAR_RUN_DIR`. Do not run two
  daemons with different run directories and the same state directory during an update.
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
