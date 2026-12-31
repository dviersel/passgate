# Threat model

## Assets
- Item contents: passwords, notes, custom fields, TOTP secrets.
- Item metadata: titles, URLs, usernames, vault names.
- Proton session tokens and the user's decrypted keys.
- SSH private keys held in Proton Pass, and the right to sign with them.
- The local key, which encrypts the session, the SQLCipher cache and the upstream key files, and authenticates the policy and the audit log.

## Adversary
Any process running as the owner's user: AI coding agents with a shell, malicious npm/pip packages, compromised dev tools. It can read and write every file the user can, run any binary, replace binaries in user-writable paths, set environment variables, create Unix sockets and call `pgate` as often as it likes.

## Trust boundary
`pgated` running from the signed, notarized, hardened-runtime `Passgate.app`, the Secure Enclave, and the OS-rendered Touch ID dialog. Everything else is untrusted, including `pgate`.

## Invariants and where they are enforced

| | Invariant | Enforcement | Tests |
|---|---|---|---|
| INV-1 | No access without approval | `passgate_domain::evaluate`. Data operations need a fresh approval or a matching grant. The vault adapter fails closed while the key cell is empty. SSH signatures need a fresh approval or a live unlock. Exceptions (ADR 0016): public keys and comments of offered SSH keys are listed without approval, and `ssh lock` needs none. | `decision/tests.rs`, `tests/invariants.rs` (`inv1_*`), `tests/ssh_agent.rs`, testkit contract |
| INV-2 | Nothing readable at rest | The session, SQLCipher DB and upstream key files are encrypted with the local key. The policy and audit log are HMAC-authenticated with HKDF subkeys. The local key is stored only wrapped by the Secure Enclave key (`biometryCurrentSet`). Exception (ADR 0016): the list of offered SSH keys is a keychain item protected by the daemon's identity, not by a fingerprint. It holds no private key. | `policy_store`, `audit` unit tests, macOS manual tests |
| INV-3 | Only the genuine daemon can use the SE key | Data-protection keychain plus an access group bound to the team ID. The daemon refuses to start unless it is signed by the team. | conformance `foreign_wrapped_key_is_rejected`, manual A4 |
| INV-4 | Grants are narrow | A grant is scoped to (pid, pidversion, executable) × exact references × grant class. Reads and lists only. TTL is 0..=300 s. Exception (ADR 0016): SSH unlocks (key × tab or app × SSH login or git signature) last up to `ssh-unlock` seconds, 28800 by default. | `decision/tests.rs` properties, `ssh/tests.rs`, `tests/ssh_agent/signing.rs`, `inv4_*` |
| INV-5 | Approvals are bound to the request | The prompt text is built by the daemon. `ApprovalTicket` is single-use and request-bound. Every unlock is a new hardware operation with reuse duration 0. | `inv5_*`, conformance `every_unlock_needs_fresh_approval` |
| INV-6 | Context is honest and complete | `prompt_for`: deterministic, bounded and escaped. References with control, bidi or invisible characters are rejected. SSH prompts name the key, the use, the program behind the request and, for an app, its team and signing id. | prompt snapshots and properties, `hostile_executable_path_is_escaped` |
| INV-7 | The CLI holds nothing | `pgate` writes only `inject` output files that the user asked for. | code review, CLI tests |
| INV-8 | The CLI only talks to the genuine daemon | Audit token of the peer plus a code-signing requirement check, before any request is sent. Exception (ADR 0016): `ssh` and `git` cannot verify the agent socket. The daemon stops signing when that socket is removed or replaced; a relay that `ssh` is pointed at in another way is not noticed. | `inv8_*`, manual A5 |
| INV-9 | No secrets in argv, logs or crash output | `SecretValue` and `LocalKey` redact `Debug` and zeroize. Values come from stdin. | `inv9_no_secret_in_logs` (canaries) |
| INV-10 | Config cannot be weakened silently | HMAC policy file bound to a generation kept in the daemon's keychain access group (ADR 0013). Missing, forged or rolled back → strictest policy. Changes need a fresh approval. | `inv10_*` |
| INV-11 | Fail closed | Every error path denies: identification, backend, crypto, IPC. | `inv11_*` |
| INV-12 | Tamper-evident audit | HMAC hash chain plus an authenticated head. Tampering is recorded and surfaced. | `audit` tests, `inv12_*` |
| INV-13 | Bounded IPC | 1 MiB frames, versioned, strict CBOR, 5 s request read, 90 s total, one request per connection. The agent socket has bounded messages, strict parsing, 5 s per message, 2 min idle, 32 connections, and several requests per connection. | proto tests, `inv13_*`, fuzz targets (`ssh_agent` among them) |

## Known residual risks (by design, not fixed)
- **A secret handed to a process is in that process.** With `pgate run`, the child's environment may be readable by other processes of the same user on some systems.
- **A grant can be abused within its window by the same process.** It is limited to the same pid, pidversion and executable, the same references and the same operation class. Set `grant-ttl 0` to disable grants.
- **Blind approval.** A user who approves without reading is not protected. The prompt design is the mitigation.
- **Other Proton access paths.** The Proton Pass desktop app and browser extension are not covered.
- **Audit events while locked** are kept in memory until the next unlock and are lost if the daemon dies first (ADR 0005). This includes signatures made under an SSH unlock: they are lost if the daemon restarts before the next approval. Any program of the user can cause that on purpose by killing the daemon, and so erase the records of signatures it made in an unlocked tab. Rolling back the audit log and its head together to an older consistent pair is not detected.
- **Unverified policy display.** Before the first unlock, `pgate policy show` reads the policy file without verifying it. That file can only make the daemon deny or prompt, never allow (ADR 0006).
- **Unverified prompt sound.** While locked, the daemon reads the prompt sound settings from the unverified policy file. Tampering can only silence or change the chime, never grant access (ADR 0014).
- **Replacing `pgate`.** It is installed in `/usr/local/bin`, which is not user-writable. A malicious replacement elsewhere on `PATH` gains nothing (INV-7, INV-8), but it can print misleading terminal output. The Touch ID dialog text is authoritative. With Homebrew on Apple silicon, `/opt/homebrew/bin` is user-writable, so prefer the `.pkg` install or call `/usr/local/bin/pgate` explicitly.
- **Requester granularity.** The requester is `pgate`'s parent. A shell loop shares one requester, so one approval serves the loop. Separate agent tool calls usually spawn new shells and need new approvals. An agent that keeps one long-lived shell gets grant reuse within the TTL.
- **`env import` backup.** `pgate env import` leaves the original file, plaintext values included, at `<file>.pgate-backup` (mode 0600) until the user deletes it. Inside a git work tree it refuses unless the backup would be git-ignored and untracked, so the backup is not committed by accident; it is still readable by the user's own processes until removed.
- **An unlocked tab (SSH).** Anything running in an unlocked tab can use that key, and for a GUI app, anything it starts outside a terminal.
- **Typing into another tab (SSH).** A program that can type into another tab (tmux, or an app with macOS Automation permission) can use that tab's unlock.
- **A relaying fake agent (SSH).** `ssh` cannot check its agent. A program of the user can stand between `ssh` and Passgate and pass requests on, so that the prompt the owner expects unlocks the key for the relay's tab. Passgate remembers which socket files it made and looks at them about once a second and at every signing request. If `agent.sock` was removed, replaced, or moved and put back, it ends all unlocks and refuses to sign until it restarts (`AgentSocketReplaced` in the audit log). That does not catch the whole state directory being renamed and put back between two looks, nor a relay that never touches the socket: a program can point `ssh` at itself through `~/.ssh/config`. The prompt is the protection there. Its requester line should say `ssh · Apple · com.apple.ssh` (`ssh-keygen` for a commit), or name the owner's own app; a relay shows up as itself.
- **Restarting with a fake socket in place.** The daemon does not start while another program answers on its socket path. Stop that program first.
- **Changes in Proton Pass and live unlocks (SSH).** The daemon looks at the item only after a prompt. A key that is already unlocked keeps signing for up to 8 hours (`ssh-unlock`) after its item was changed or trashed in Proton Pass. `pgate ssh lock` ends that.
- **Keys in memory (SSH).** Unlocked SSH private keys stay in daemon memory for hours instead of seconds.
- **A very short screen lock.** The daemon looks at the login session about once a second and at each signing request, so a lock that is undone within about 1 s may go unnoticed. Sleep is noticed afterwards, from the total sleep time.
- **Lock detection is undocumented.** It reads a macOS session key that Apple does not document. Check it after each major macOS update (`docs/MANUAL_TESTS.md`, section F).
- **Blocking SSH prompts.** A local program can block new SSH prompts for 5 minutes by provoking ten that are not approved. Live unlocks keep working.
- **Program names are trusted.** The prompt picks the program behind a request by process name, skipping shells, `git`, the ssh tools and `pgate`, so a program named `zsh` is skipped.
- **A new `exec`, a new tab.** `exec` in the process that leads a tab's session (often the shell) makes it a new tab, so the next signature asks again.
- **Agent forwarding** is refused only for clients that say they forward (`session-bind@openssh.com`, OpenSSH 8.9 or later). SSH libraries, such as one built into an IDE, may forward without saying so. The remote host can then use an unlocked key through that client's tab.
- **Signed apps that run any code.** An Electron app started as Node (`ELECTRON_RUN_AS_NODE=1`) runs a script of someone else but is shown as that app, with its team and signing id. It gets a tab of its own and needs its own touch.
- **Out of scope:** root or admin, kernel compromise, physical attacks on an unlocked machine, compromise of Proton's servers.
