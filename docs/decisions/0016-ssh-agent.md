# 0016: SSH agent

- Status: accepted (2026-12-28). Design: `docs/superpowers/specs/2026-12-24-ssh-keys-design.md`.

## Context
The owner wants to leave 1Password for Proton Pass. That needs an SSH agent: private keys live in Proton Pass and are never stored unencrypted on disk, and `ssh` and `git` work without a new Touch ID for every command. Grants (INV-4) cannot do that: they last at most 300 s and belong to one process, and every `git push` is a new process. The version 1 non-goal "SSH agent" (HANDOVER.md section 1) is lifted.

## Decision

### Where the agent runs
`pgated` serves the SSH agent protocol on a second socket, `agent.sock` in the state directory (mode 0600, same-user peer). It supports list, sign and `session-bind@openssh.com`; everything else gets the failure reply. Unlike on the main socket, one connection may carry several requests. It is the only option that enforces per-tab unlocks for every program, including GUI apps.

Rejected:
- Loading keys into Apple's `ssh-agent` for 8 hours. Small, but any process of the user can then use the key.
- Secure Enclave keys (for example Secretive). Harder to copy, but the keys cannot live in Proton Pass, be imported or move to a new Mac, and there is no timed or per-tab unlock.
- A `pgate ssh` wrapper for git. It could verify the daemon (INV-8), but programs that call `ssh` directly bypass it.

### Unlocks
An unlock covers one key, for one terminal tab or GUI app, for two uses: SSH login and signatures in the `git` namespace. Any other namespace needs a fresh Touch ID and creates no unlock. It starts at the first signing request and lasts `ssh-unlock` seconds (default 28800, 0 to 86400, 0 = Touch ID for every signature). Use does not extend it. The strictest policy uses 0, and the field is left out of `policy.json` at its default, so older files keep their MAC (ADR 0014).

It ends at the earliest of: that time, screen lock, switching to another macOS user, sleep, the tab's session leader or the app exiting, `pgate ssh lock`, logout, any policy change, the key no longer being offered, or a daemon restart. If the state of the login session cannot be determined, all unlocks end and none is made (INV-11).

The daemon keeps only the unlocked SSH private keys in memory. The local key, and with it the rest of the vault, is dropped as before.

### Tabs
Decided from kernel data only, starting at the process connected to the agent socket.
- Walk up its ancestors to the first process with a controlling terminal. The tab is that terminal and its session leader (pid and pidversion). Looking at the connected process alone is not enough: a command run by an AI agent often has no terminal of its own, but the agent above it has the tab's.
- With no terminal anywhere: the outermost ancestor below launchd, if it runs from a validly signed `.app` bundle.
- Otherwise there is no tab, and every signature needs a fresh Touch ID. That is also the case when a process of another user is reached first, because its terminal cannot be read. Other lookup failures deny.

An app tab includes the code signature, and the prompt shows team and signing id after the name (`IntelliJ IDEA · 2ZEFAR8TH3 · com.jetbrains.intellij`). The name is that of the bundle folder, which anyone can choose, and the developer chooses the signing id. The team id is the part an attacker cannot choose.

### The list of offered keys
While locked the daemon must answer list requests and name the key in a prompt, so it needs public key, comment, title, vault name and item ids without Touch ID. The list is a keychain item in the daemon's access group, next to the policy generation (ADR 0013), so no other program can read or change it (INV-3). A plain file was rejected: another process could swap titles, so that a prompt names a harmless key while an important one is used. After approval the daemon checks that the item it read still has that id, key, title and vault. If not, it denies.

A changed name is updated in the list. An item in the trash is taken off the list and its unlocks end; otherwise every push would ask for a touch and then fail. Only an item seen in the trash counts. The Proton library leaves out items and vaults it cannot open, for example when fetching a key fails, so an item that is merely missing stays offered.

Without a Proton session nothing can be read, so the daemon refuses before the prompt, unless an unlock serves the request.

### A replaced socket
The state directory belongs to the user, so any of their programs can move `agent.sock` aside, listen there itself and relay to the daemon. Before the daemon serves a socket, it connects to its path, checks that it reaches itself, and remembers device, inode and ctime of the file. If that fails, the socket counts as replaced. It compares them about once a second, before a signing prompt is shown, before an unlock is used and before it signs after an approval.
- `agent.sock` missing or replaced: all unlocks end and signatures are refused without a prompt until the daemon restarts, also when the old socket is put back. Honest clients cannot reach the daemon then anyway.
- `pgated.sock` missing or replaced: a warning in the log, because `pgate` verifies the daemon (INV-8).

A rename changes the ctime, so a socket that was moved and put back between two looks is noticed at the next one. Changing the mode, owner or extended attributes of the socket has the same effect; connecting to it or listing the directory has not.

This is defence in depth. It does not catch the whole state directory being renamed and put back between two looks, or a relay that `ssh` is pointed at through `~/.ssh/config`. The requester line of the prompt should say `ssh`, signed by Apple, or the owner's own app.

### Forwarding
A connection bound with the forwarding flag gets no signatures. Invalid session-bind signatures close the connection, and so does any bind after one without forwarding. Binds with a host key type that cannot be verified here (for example RSA) are accepted, because `ssh` may use them.

### Prompts and approvals
- Requests for the same key and tab share one prompt when an unlock will follow. Otherwise every signature has its own (INV-5).
- An approval runs apart from any one connection. The prompt is dismissed when no client waits any more.
- `ssh lock`, a policy change, a screen lock or sleep while a prompt is up mean that no unlock is stored. A logout or a removed key also refuses the signature.
- Cancelled prompts are counted per tab (3 in 60 s), with one shared count for requests without a tab. Since a new `ssh` or tab costs nothing, a second limit counts all SSH prompts together: 10 cancelled, timed out or abandoned within 300 s refuse new ones for 300 s.
- Records made under an unlock wait in memory until the local key is there (ADR 0005). When that buffer is full, the unlock does not serve and a fresh Touch ID writes it out, so no record is dropped silently.
- A client that leaves does not cancel the item read that follows its approval. Proton may renew the session during the read, and cutting it off could lose the new token and log the owner out. The key is then dropped unused. Likewise, storing a new key and deleting an offered one finish even if `pgate` gave up. A read or write that hangs is ended after 60 s.

### Keys and commands
`pgate ssh create|import|add|remove|list|lock`. New keys are Ed25519; import and add also take ECDSA P-256/384/521. Post-quantum keys are a later release. An import is its own operation with its own prompt, showing the fingerprint: a key brought from outside is known to whoever supplied it, so it must not look like a new one (INV-6).

Git signs through `ssh-keygen`, which finds an agent only through `SSH_AUTH_SOCK`. `pgate-ssh-sign` is `pgate` under a second name (a link next to it): it sets that variable to `agent.sock` and replaces itself with `/usr/bin/ssh-keygen`.

## Exceptions to the invariants
- **INV-1:** any process of the user can list the public keys and comments of offered keys, without approval. `pgate ssh lock` needs none either; it only takes access away. A signature may be served from an unlock.
- **INV-2:** the list of offered keys is protected by the daemon's identity, not by a fingerprint.
- **INV-4:** SSH unlocks may last longer than 300 s and cover a tab rather than a process, for signatures only. They open nothing else in Proton Pass.
- **INV-8:** `ssh` cannot check that the agent is genuine. A fake agent cannot obtain a key. It can answer with a key of its own, not answer, or pass requests on to the daemon, so that a prompt the owner expects unlocks the key for the relay's tab. See "A replaced socket".

## Consequences
- Unlocked SSH keys stay in daemon memory for hours instead of seconds. A key that is already unlocked keeps signing for up to 8 hours after a change in Proton Pass; `pgate ssh lock` ends that.
- Killing the daemon loses the buffered records of signatures made under an unlock (ADR 0005), and any program of the user can do that.
- Anything that runs in an unlocked tab can use that key. See `docs/THREAT_MODEL.md` for the other residual risks.
- Refusing forwarding depends on the client sending `session-bind@openssh.com` (OpenSSH 8.9 or later). SSH libraries that forward without it are not noticed.
- Screen lock detection reads an undocumented key of the macOS session dictionary. Check it after each major macOS update.
- `PeerIdentifier` gains `identify_client`, `KeyGuard` gains the offered-key list, and there is a new `SessionMonitor` trait (`docs/BACKENDS.md`).
