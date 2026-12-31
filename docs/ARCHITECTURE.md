# Architecture

See HANDOVER.md section 6 for the original design. Summary of what is built:

| Crate | Role |
|---|---|
| `passgate-domain` | Pure rules: `ItemRef` parser, `Operation`, `evaluate`, grants (`GrantSet`, `GrantClass`), `Policy`, `prompt_for`, `CancellationLimiter`, audit events. No I/O. |
| `passgate-ssh` | SSH keys, what is being signed, the agent message codec. No I/O. |
| `passgate-proto` | CBOR frames `{v, msg}`, 1 MiB cap, strict decoding, `SecretValue`, default paths. |
| `passgate-backend-api` | `ApprovalBackend`, `KeyGuard`, `PeerIdentifier`, `SessionMonitor`, `DaemonVerifier`, `VaultPort`, `KeyCell`, `LocalKey`, conformance suite. |
| `passgate-backend-macos` | Touch ID (`LAContext`), Secure Enclave wrap/unwrap, `LOCAL_PEERTOKEN` peer identification, tabs, screen lock and sleep, code-signing checks. |
| `passgate-backend-fake` | INSECURE scriptable backend for tests and `insecure-dev` builds. |
| `passgate-backend-linux` | Skeleton only (see BACKENDS.md). |
| `passgate-proton` | `VaultPort` on top of Proton's `pass` + `pass-db`. |
| `passgate-daemon` | `pgated`: connection handling, access control (`access.rs`), handlers, policy store, audit log, SSH agent (`ssh/`). |
| `passgate-cli` | `pgate`: thin client. Under the name `pgate-ssh-sign` it runs `ssh-keygen` against the agent socket. |
| `passgate-testkit` | `FakeVault`, canary secrets, `VaultPort` contract tests. |

## Request flow
1. `pgate` connects to `pgated.sock` (0700 directory, 0600 socket), verifies the daemon (INV-8) and sends one `Request`.
2. `pgated` identifies the requester from the kernel (audit token → parent process → code signature) and reads the request within 5 s.
3. `Request` → `Operation`. `evaluate` returns one of three outcomes:
   - Allow from a grant: the key is already in memory, serve.
   - Deny: policy disables the operation, or the requester is rate limited.
   - Needs approval: one prompt at a time and at most 4 queued; `KeyGuard::unlock(prompt)` (Touch ID + Secure Enclave decrypt) puts the key in the `KeyCell`, the policy MAC is verified, and a grant is created for reads.
4. The vault adapter serves the request. Audit events are appended; while locked they are buffered.
5. When no grant is alive and no request is active, the key is zeroized and the vault adapter drops its caches (`on_lock`).

## SSH signature flow (ADR 0016)
1. `ssh`, or `ssh-keygen` started by `pgate-ssh-sign`, connects to `agent.sock`. `pgated` identifies the connected process itself, its terminal tab or app, and the program behind it.
2. Listing returns the offered public keys without approval. The list is a keychain item of the daemon, readable while locked.
3. A sign request must be SSH user authentication or an `SSHSIG`, on a connection that is not forwarded.
4. A live unlock for that key and tab signs at once. Otherwise: Touch ID, read the item from Proton Pass, check that it is the key the prompt named, sign, and keep the private key in memory for the unlock.
5. A check once a second ends unlocks on screen lock, user switch, sleep, expiry, a closed tab or a replaced agent socket.

## Files in the state directory (`~/Library/Application Support/Passgate`, 0700)
`pgated.sock`, `agent.sock` (SSH agent, 0600), `local.key.wrapped` (SE-wrapped local key), `policy.json` (HMAC), `audit.log` + `audit.head` (HMAC chain), `proton/` (session and SQLCipher DB encrypted with the local key, plus upstream key files encrypted by `pass`).
