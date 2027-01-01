# SSH keys: design

Date: 2026-12-24. Status: approved 2026-12-28.

Choices marked **(owner)** were made by the owner. Everything else is our call
and open to correction.

## Why
The owner wants SSH key pairs created, stored and used through Passgate: private
keys live in Proton Pass and never on disk, and `ssh` and `git` work "without
continuously having to unlock it" **(owner)**. Today `pgate` can only read an
existing SSH key item, and the owner's SSH config sends every host to
1Password's agent.

The core problem, in the owner's words, is "to prevent unauthorized use and/or
access to my ssh private keys" **(owner)**. Passgate exists so the owner can leave
1Password for Proton Pass **(owner)**. 1Password's agent already gives per-tab
approvals of up to 8 hours or more, so leaving it without a replacement would
lose that protection.

Existing grants cannot give this. They last at most 300 s and belong to one
process, and every `git push` is a new process.

## Releases
1. **Replace 1Password (owner):** everything below except post-quantum keys. New
   keys are Ed25519; import takes Ed25519 and ECDSA.
2. **Post-quantum keys:** `--type pq`, importing `ssh-mldsa44-ed25519`, and the
   section "Post-quantum notes". They do not help against malware and GitHub does
   not accept them yet, so they must not delay release 1. Until then `--type`
   accepts only `ed25519`, and a post-quantum import is refused as unsupported.

The owner keeps 1Password for SSH until release 1 works, then moves one host at a
time.

## Goals
- Create a key pair in Proton Pass: Ed25519 (works with GitHub) or post-quantum.
- Import an existing private key, and offer SSH key items already in Proton Pass.
- An SSH agent inside `pgated` that `ssh`, `git` and GUI apps use directly.
- One Touch ID unlocks **one key for one terminal tab** **(owner)**, or for one
  GUI app, for up to 8 hours.
- Git commit signing through the same unlock.

## Non-goals
- One key that is both post-quantum and accepted by GitHub. It does not exist
  yet: GitHub staff said on 2026-12-04 that they want to ship
  `ssh-mldsa44-ed25519`, without a date
  (<https://github.com/orgs/community/discussions/214623>). Nothing here may
  block using such a key with GitHub once it is accepted.
- Uploading public keys to GitHub or servers.
- RSA, DSA, hardware (`sk-`) keys, certificates, `ssh-mldsa87-p384`.
- Agent forwarding, and adding keys with `ssh-add`.
- Limiting an unlock to particular hosts.
- Editing the user's SSH or git config.
- Linux.

## Anti-goals
- A private key leaving the daemon through the agent, or `pgate ssh` ever
  printing or writing one. (`pgate get` on the item's private key field keeps
  working as today, with its own approval.)
- An unlock that also opens anything else in Proton Pass.
- An unlock in one tab silently serving another tab.
- Prompts for hosts that do not use a Passgate key.

## Approaches
1. **Chosen (owner): the agent runs inside `pgated`**, on a second socket. Most
   work, but the only option that enforces per-tab unlocks for every program,
   including GUI apps.
2. Rejected: load keys into Apple's `ssh-agent` for 8 hours. Small, but any
   process of the user can then use the key.
3. Rejected: Secure Enclave keys (for example with Secretive). Stronger against
   copying, because the key cannot be exported at all. But keys cannot be stored in
   Proton Pass, imported or moved to a new Mac, and Secretive's README mentions no
   timed or per-tab unlock.
4. Rejected: a `pgate ssh` wrapper used by git. `pgate` could verify the daemon
   (INV-8), but programs that call `ssh` directly bypass it.

## Commands
```
pgate ssh create --vault V --title T [--type ed25519|pq] [--comment C]
pgate ssh import --vault V --title T [--comment C]     # private key on stdin
pgate ssh add <pass://vault/item>                      # offer an existing item
pgate ssh remove <pass://vault/item>                   # stop offering it
pgate ssh list
pgate ssh lock
```
- `create`: the daemon generates the pair; the private key never reaches `pgate`.
  Default type `ed25519`; `pq` is OpenSSH's `ssh-mldsa44-ed25519`. Default
  comment: the title. The key has no passphrase, because Proton Pass encrypts it.
- `create`, `import` and `add` print only the public key line on stdout, so
  `pgate ssh create … > ~/.ssh/github.pub` works. Setup lines go to stderr.
- `import` accepts OpenSSH-format Ed25519, ECDSA (P-256/384/521) and
  `ssh-mldsa44-ed25519` keys. For an encrypted key `pgate` asks for the
  passphrase on the terminal without echo; the key is stored decrypted.
  Unsupported types are refused before the prompt, with the reason.
- `create` and `import` make a Proton Pass item of the SSH key type and offer it
  through the agent at once. A title that already exists in the vault is refused.
- `create`, `import`, `add` and `remove` always need a fresh Touch ID and respect
  `allow-writes`. `remove` leaves the item in Proton Pass.
- `list` shows title, vault, type, fingerprint and whether the key is unlocked in
  this tab. It is approved like `item list`.
- `lock` drops all SSH unlocks at once and needs no approval.
- `pgate item delete` on an offered key also stops offering it. Logout clears the
  whole list of offered keys.
- `add` refuses an item whose key type is unsupported. For an item whose key still
  has a passphrase, it refuses and points to `import`.

## Setup shown to the user
```
Host github.com
  IdentityAgent "~/Library/Application Support/Passgate/agent.sock"
  IdentityFile ~/.ssh/github.pub
  IdentitiesOnly yes
```
Must sit above a general `Host *` block, because OpenSSH uses the first value it
finds. This lets the owner leave 1Password one host at a time. `IdentityFile`
with the public key makes `ssh` ask only for that key, which avoids prompts for
other keys and "too many authentication failures".

Commit signing: `ssh-keygen`, which git calls, does not read the SSH config and
finds an agent only through `SSH_AUTH_SOCK`. Ship a helper `pgate-ssh-sign` (the
`pgate` binary under a second name) that sets that variable to Passgate's socket
and replaces itself with `/usr/bin/ssh-keygen`, passing all arguments on. The
user sets `gpg.format=ssh`, `gpg.ssh.program=pgate-ssh-sign`,
`user.signingkey=~/.ssh/github.pub`.

## Unlocks
A new kind of approval beside grants. Grants stay exactly as they are.

- **Covers:** one key, one tab or GUI app, and two uses: SSH login
  authentication, and signatures in the `git` namespace. Any other signature
  namespace needs a fresh Touch ID every time and creates no unlock.
- **Starts:** at the first signing request, with a Touch ID prompt.
- **Ends** at the earliest of: the configured time, screen lock, system sleep, the
  tab's session leader or the GUI app exiting, `pgate ssh lock`, logout, a policy
  change, the key being removed, a daemon restart. Use does not extend it.
- **Policy:** `pgate policy set ssh-unlock <seconds>`, 0 to 86400, default 28800
  (8 h). 0 means a prompt per signature. The strictest policy (missing or forged
  policy file) uses 0. Old policy files must stay valid, as in ADR 0014.
- **Memory:** the daemon keeps only the unlocked SSH private keys. The local key,
  and with it the rest of the vault, is dropped as today.

### What counts as a tab
Decided from kernel data only, starting at the process connected to the agent
socket (the peer itself, not its parent as for `pgate`):

1. Walk up the ancestors to the first process with a controlling terminal. The
   tab is that terminal device plus its session leader (pid and pidversion).
2. If none has a terminal: the outermost ancestor directly below launchd, if it
   runs from a validly signed `.app` bundle (pid, pidversion, executable).
3. Otherwise there is no tab: every signature needs a fresh Touch ID.
4. Anything that cannot be determined is denied (INV-11).

Checked on the owner's Mac: a command run by Claude Code has no terminal of its
own and sits in a new session, but its ancestor `claude` has the tab's terminal.
So step 1 must walk ancestors and must not look only at the peer.

Consequence: Claude Code in its own tab needs its own touch **(owner)**. Started
in a tab that is already unlocked, it is covered by that unlock.

## Prompt
```
Use SSH key "github" (Work) to log in as git
In this tab for up to 8 h
⌨ ssh · Apple · com.apple.ssh · pid 42
↳ git ← zsh ← claude ← zsh ← Warp
```
- The use comes from parsing the data to be signed: "to log in as <user>" or "to
  sign a git commit or tag". The second line is absent when no unlock follows.
- The host is not shown. `ssh` gives the agent the server's host key but not its
  name, and `known_hosts` is writable by any process, so a name would not be
  trustworthy.
- The chain must always show the program behind the request (`claude` above), even
  when the normal limit of 3 shown ancestors would cut it off. Shells, `git`,
  `ssh` and `ssh-keygen` do not count as that program.

## Agent behaviour
- Socket `agent.sock` in the state directory, mode 0600. The peer must be the same
  user, checked as for the main socket.
- Supported: list identities, sign, and `session-bind@openssh.com`. Everything
  else gets the protocol's failure reply.
- **Listing needs no approval**, because `ssh` lists keys on every connection. It
  returns public keys and their comments. This is a deliberate exception to INV-1.
- **Signing accepts only** well-formed SSH user authentication data and `SSHSIG`
  data. Anything else is refused without a prompt.
- **Forwarding is refused:** a connection bound with the forwarding flag gets no
  signatures. Session-bind signatures are verified, and invalid ones fail the
  connection.
- INV-13 applies: bounded message size, read timeouts, a cap on open connections,
  strict parsing, and a fuzz target. Unlike the main socket, one connection may
  carry several requests.
- Concurrent requests for the same key and tab share one prompt.
- The cancel limiter counts per tab here, since every `ssh` is a new process.
  Requests without a tab share one bucket.
- Every signature is audited: key, use, tab, and whether it came from an unlock.
  Records made while the local key is absent are buffered as in ADR 0005.

## The list of offered keys
While locked, the daemon must answer list requests and name the key in a prompt.
It therefore needs, without Touch ID: public key, comment, title, vault name, and
the item's upstream ids.

Store this in a keychain item in the daemon's access group, next to the policy
generation. Other programs can neither read nor change it (INV-3). A plain file is
ruled out: another process could swap titles, so that the prompt names a harmless
key while an important one is used.

After an unlock, the daemon checks that the private key it read matches the
requested public key and that the title and vault still match the list. On a
different key: deny and audit. On a changed title or vault: update the list, deny,
and let the user retry with an honest prompt.

## Effect on the security rules
Record in a new ADR and update HANDOVER.md, `THREAT_MODEL.md` and the README:
- HANDOVER.md lists an SSH agent as a v1 non-goal; this lifts it.
- **INV-1:** public keys and comments of offered keys are readable by any process
  of the user.
- **INV-2:** the list of offered keys is protected by the daemon's identity but
  not by a fingerprint.
- **INV-4:** SSH unlocks may last longer than 300 s and cover a tab, for
  signatures only.
- **INV-8:** `ssh` cannot check that the agent is genuine. A fake agent cannot
  obtain a key. It could answer with its own key or refuse to answer.

Residual risks to document:
- Anything running in an unlocked tab can use that key, and for a GUI app,
  anything it starts outside a terminal.
- Programs that can type into another tab (tmux, or an app with macOS Automation
  permission) can use that tab's unlock.
- Unlocked SSH keys stay in daemon memory for hours instead of seconds.

## Post-quantum notes
- OpenSSH 10.6 or later is needed on both sides. `create --type pq` says so, and
  says that GitHub does not accept the type yet.
- `ssh-key` supports the type behind its `mldsa44-ed25519` feature. Version 0.7.0 is
  in our lock file through Proton's libraries; 0.7.1 is current.
- `deny.toml` ignores RUSTSEC-2025-0144 (an ML-DSA timing leak) because "Passgate
  does not use ML-DSA signing". This feature makes that untrue. It does not block us:
  the leak is fixed from `ml-dsa` 0.1.0-rc.3, and `ssh-key` uses 0.1.3. The affected
  0.0.4 comes in only through Proton's `pgp`. Correct the reason in `deny.toml`, and
  keep the fixed version for signing on every upgrade.
- Proton's own generator makes only Ed25519 and RSA. Whether Proton's apps open and
  edit a post-quantum item without damage is unknown and needs a manual test before
  release.

## Testing
Follow HANDOVER.md section 7. Beyond the usual INV-named tests:
- Interoperability with the system's OpenSSH: generated keys load in `ssh-keygen`,
  and agent signatures (login and commit) verify for each supported type.
- Property tests: an unlock never serves another key, tab or use, or outlives any
  of its end conditions.
- Tab detection for: a plain shell, a process in a new session without a terminal, a
  GUI app, an orphaned background process, and a reused terminal device.
- No private key in logs, audit, stdout or `pgate` memory after `create`.
- Manual: Touch ID text, `git push` twice, Claude Code in a second tab, IntelliJ,
  screen lock, sleep, commit signing, and a post-quantum item in Proton's apps.

## Left to the builder
- Module layout, IPC message shapes, and whether to use an agent protocol crate or
  write the three messages by hand.
- How to detect screen lock and sleep. A detection failure ends all unlocks.
- Exact limits and timeouts.
- Suggested order for release 1: create, import and storage first, then the agent,
  then unlocks and their end conditions, then commit signing.
