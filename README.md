# Passgate

**A Touch ID gated command-line client for Proton Pass. Unofficial, not affiliated with Proton AG.**

Passgate (`pgate`) lets scripts, shells and AI coding agents use secrets from Proton Pass. **No local process can read, list or change anything without you confirming it with Touch ID.** Every confirmation shows exactly which process asks, for which items, and for what.

It is an alternative to Proton's official `pass-cli`. `pass-cli` stores its session key in the login keychain, so any process running as you, AI agents included, can read all your secrets without asking.

> Trust the Touch ID dialog, not the terminal. The dialog text is written by the signed daemon. Terminal output can be faked by anything running as you.

## How it works

```
agents / scripts / shells ──> pgate (thin, untrusted) ──unix socket, verified──> pgated (signed, hardened)
                                                                                    │  policy, grants, audit
                                                                                    │  Touch ID + Secure Enclave
                                                                                    └─ Proton API (end-to-end encrypted)
```

- `pgated` runs from a signed, notarized `Passgate.app`. It holds your Proton session encrypted under a key that only the **Secure Enclave** can unwrap, and only after **Touch ID** (`biometryCurrentSet`).
- `pgate` stores nothing. Before sending a request it checks that the process behind the socket is the genuine, signed daemon.
- Each request is approved separately. The Touch ID dialog shows the operation, every item, the requesting process with its code signature and pid, and its parent chain:
  ```
  Passgate is trying to read password of "GitHub" (Work)
  ⌨ zsh · Apple · com.apple.zsh · pid 49953
  ↳ claude ← Terminal
  ```
  Signed requesters always show their verified signing identifier, so a renamed copy of a signed binary cannot pass for another program. Unsigned requesters are flagged with `⚠️ … · UNSIGNED`. A long parent chain keeps its nearest process and its origin (such as `Terminal`) and leaves out the middle, so wrapper processes cannot hide where a request came from. In vault, item and process names, these markers and any look-alike symbols (including emoji) are shown escaped as `\u{…}`, so a name cannot imitate them. Long names are shortened field by field, so the signer, `UNSIGNED`, pid and command are always visible; long paths and commands keep their start and end.
- **Grants**: after you approve a read, *the same process* may repeat *the same read* without prompting for up to 60 s (configurable from 0 to 300 s). Writes, policy changes, login and logout always prompt.
- A process that cancels 3 prompts within 60 s is auto-denied for 60 s, so an agent cannot spam you until you tap out of habit.
- `pgated` is also an SSH agent: keys stay in Proton Pass, and one Touch ID unlocks one key for one terminal tab (see [SSH keys](#ssh-keys)).
- Every decision goes into a tamper-evident audit log (HMAC hash chain). Secret values are never logged.

## Install

Requirements: macOS 13 (Ventura) or later on Apple silicon, Touch ID with at least one enrolled finger, and a Proton account with Proton Pass.

With Homebrew:

```sh
brew install --cask dviersel/tap/passgate
```

This installs the app and registers its background agent. It also puts `pgate` in `/usr/local/bin`, owned by root, and asks for your password to do so. It refuses if that folder is writable by your user, and it checks `pgate`'s signature first.

Or by hand:

1. Download `Passgate-<version>.zip` from [GitHub Releases](https://github.com/dviersel/passgate/releases) and check it against the `.sha256` file next to it.
2. Unzip it and install both parts owned by root, so that a process running as you cannot replace them:
   ```sh
   sudo ditto Passgate.app /Applications/Passgate.app
   sudo install -m 0755 -o root -g wheel pgate /usr/local/bin/pgate
   sudo ln -s pgate /usr/local/bin/pgate-ssh-sign                # for git commit signing
   /Applications/Passgate.app/Contents/MacOS/pgated --register   # starts the background daemon
   pgate status                                                  # should report the daemon as verified
   ```
   macOS then lists Passgate under System Settings → General → Login Items & Extensions.

Both binaries are signed with a Developer ID and notarized by Apple.

### Build from source

Passgate only works when it is signed, because the CLI and the daemon check each other's code signature. To build it yourself you need your own Apple Developer ID. See [docs/RELEASING.md](docs/RELEASING.md), then:

```sh
packaging/macos/build-app.sh && packaging/macos/sign.sh && packaging/macos/install-dev.sh
```

For development without signing, `cargo nextest run --workspace --features passgate-daemon/insecure-dev,passgate-cli/insecure-dev` runs the test suite against a fake backend.

### Uninstall

Log out first. Logging out revokes the Proton session and deletes the Secure Enclave key, and it needs the daemon, so do it before removing anything:

```sh
pgate logout
brew uninstall --cask --zap passgate      # Homebrew; --zap also deletes ~/Library/Application Support/Passgate
packaging/macos/uninstall.sh              # manual or source installs: logs out, then removes everything
```

## Quick start

```sh
pgate login                                   # web login in your browser; enrols the Secure Enclave key
pgate get pass://Work/GitHub/password         # Touch ID, then prints the value (no newline)
pgate run --env-file .env -- npm run deploy   # one Touch ID for every pass:// value in .env and the environment
pgate inject -i config.tpl -o config.yml      # fills {{ pass://... }} placeholders; output file is mode 0600
pgate item list --vault Work                  # Touch ID
pgate env import .env --vault Work            # checklist, one Touch ID; moves the values into an item, rewrites .env
pgate status                                  # no Touch ID; shows no item data
```

All commands: `login`, `logout`, `status`, `vault list`, `item list|view|create|edit|delete`, `get`, `run`, `inject`, `env import`, `ssh create|import|add|remove|list|lock`, `policy show|set`, `audit tail`, `completions`. Add `--json` for machine-readable output. Secret values are never accepted as arguments: `item create --password-stdin` and `item edit --set password=-` read them from stdin.

`item create --type login|note|custom` picks the item type (default `login`). A `custom` item is Proton Pass's "Other" type: a title, a note (from `--password-stdin`) and nothing else.

### Moving an env file into Proton Pass

```sh
pgate env import .env.local --vault Work [--title "myapp .env.local"] [--type custom|login|note]
```

`env import` moves the literal values of an env file into one new item, then rewrites the file so `pgate run --env-file` reads them from Proton Pass:

1. It lists every `KEY=VALUE` line in a checklist showing the name, the value's length and a shape hint (`looks random`, `URL with credentials`, `number`, …), never the value. Likely secrets are pre-ticked; public-by-design names (`NEXT_PUBLIC_*`, `*_ANON_KEY`, …) are not. Space toggles, `a` toggles all, Enter confirms, Esc aborts.
2. One Touch ID prompt shows the vault, title, type and the field names. On approval the daemon creates the item (default type `custom`, title `<directory> <file name>`) with one hidden field per selected value and the note `Imported from <path>`. With `--type login` it stores no note, since Proton Pass gives a login item none.
3. The original file is copied to `<file>.pgate-backup` (mode 0600). Each selected value is replaced by `"pass://<vault>/<title>/<KEY>"`; comments, order and unselected lines stay byte for byte. The rewritten file is mode 0600.

It refuses before the prompt when there is no terminal (an agent cannot run it), when `pgate run` could not load the file, when the backup already exists, or when the file is in a git work tree and the backup would not be ignored (add `*.pgate-backup` to `.gitignore`). It also refuses when the vault already has an item with that title. Lines that are already `pass://` references, empty values and values another loader might read differently (inline `#` comments, `$VAR` expansion, backslash escapes) are never moved. Delete the backup once `pgate run --env-file <file> -- …` works.

### SSH keys

Passgate can hold your SSH keys. The private keys live in Proton Pass and are never stored unencrypted on disk, and `ssh` and `git` use them through its agent.

#### Create a key, or use one from Proton Pass

```sh
pgate ssh create --vault Work --title passgate-github > ~/.ssh/passgate-github.pub   # Touch ID; a new Ed25519 key
pgate ssh add "pass://Work/My server key"                                            # Touch ID; a key already in Proton Pass
pgate ssh list                                                                       # Touch ID
pgate ssh remove "pass://Work/passgate-github"                                       # Touch ID; stops offering it, keeps the item
```

`create`, `add` and `import` print the public key and tell you how to set up `ssh` and `git`. Add the public key to the server or to GitHub. `>` overwrites a file, even when the command then fails, so use a new file name.

Deleting an offered key with `pgate item delete` also stops offering it, and `pgate logout` clears the whole list. A key is listed once: if you import or add it again from another item, the newest item replaces the old one.

In the Proton Pass app, a key that Passgate created or imported also shows its fingerprint and key type. Those two fields are only there for you to read: Passgate always works them out from the key itself.

#### Move one host at a time

Add a block to `~/.ssh/config`, **above** any `Host *` block and any `Host github.com` block you already have, because `ssh` uses the first value it finds. Comment the old `github.com` block out, so that you can go back to it:

```
Host github.com
  IdentityAgent "~/Library/Application Support/Passgate/agent.sock"
  IdentityFile ~/.ssh/passgate-github.pub
  IdentitiesOnly yes
```

Then check that Passgate answers, and not your old agent:

```sh
ssh -G github.com | grep -i identityagent   # must name .../Application Support/Passgate/agent.sock
pgate ssh lock                              # so that the next command has to ask
ssh -T git@github.com                       # must show Passgate's Touch ID dialog, then greet you
```

If `ssh` prints `WARNING: UNPROTECTED PRIVATE KEY FILE!` about your `.pub` file, no private key is exposed. It means that Passgate does not offer that key, for example after `pgate logout` or when Passgate is not running, so `ssh` tries to read the public key file as a private key. Offer the key again with `pgate ssh add`; the file's permissions are fine.

No Passgate dialog means Passgate did not serve the key. Hosts without such a block keep using your old agent. To go back, remove the block and uncomment your old `github.com` block.

#### Move a key from 1Password

1. If you can copy the private key in OpenSSH format, skip the file and use the clipboard, as shown below these steps. Otherwise export it as an OpenSSH private key file, with a passphrase if you can. Save it in a folder that is not synced to a cloud.
2. Import it. `pgate` asks for the passphrase. Proton Pass stores the key without it, encrypted like every item.
   ```sh
   pgate ssh import --vault Work --title passgate-github < path/to/exported-key > ~/.ssh/passgate-github.pub
   ```
3. Add the config block above and run the check. For a server key, use a `Host` block for that server and check with `ssh` to that server.
4. Only when the check shows Passgate's dialog and GitHub greets you (or the server logs you in), delete the exported file, if you made one, with `rm path/to/exported-key`. Keep the key in 1Password until you are sure you no longer need it there.

`rm` does not promise to wipe the data from an SSD, and backups and snapshots may hold a copy. So prefer not to write the key to a file at all: if you can copy the private key in OpenSSH format, pipe it from the clipboard and then clear the clipboard:

```sh
pbpaste | pgate ssh import --vault Work --title passgate-github > ~/.ssh/passgate-github.pub
pbcopy < /dev/null
```

A clipboard manager or Universal Clipboard may keep its own copy, so turn those off first.

A key never goes on the command line and is never typed: `import` only reads it from a file or a pipe.

#### A key in an older PEM format

`import` takes the OpenSSH format only, and many old PEM files hold RSA keys, which are refused either way. To convert a key file, work on a copy and give it a passphrase when `ssh-keygen` asks for a new one. An empty one leaves the key unencrypted on disk.

```sh
cp path/to/old-key path/to/copy
ssh-keygen -p -f path/to/copy                                                        # rewrites the copy in OpenSSH format
pgate ssh import --vault Work --title passgate-server < path/to/copy > ~/.ssh/passgate-server.pub
rm path/to/copy
```

For a server key, give that server its own `Host` block with `IdentityFile ~/.ssh/passgate-server.pub`, and check it like GitHub above: `pgate ssh lock`, then `ssh` to that server must show Passgate's dialog and log you in. Only then delete the original file too, unless you still need it. The same limit applies: `rm` does not guarantee that the data is gone.

#### When you need Touch ID again

One Touch ID unlocks **one key for one terminal tab**, or for one app such as an IDE, for up to 8 hours. A new tab asks again. An AI agent in a tab of its own asks too. A program with no terminal tab and no signed app behind it, such as a cron or launchd job, asks every time.

Prompts you do not approve add up: three cancelled or timed out in one tab within a minute block that tab for a minute, and ten cancelled, timed out or abandoned within 5 minutes block all new SSH prompts for 5 minutes.

The unlock ends when the time is up, the screen locks, you switch macOS users, the Mac sleeps, the tab or app closes, you run `pgate ssh lock`, you log out, you change any policy setting, you remove the key, or the daemon restarts. `pgate ssh lock` needs no Touch ID.

```sh
pgate ssh lock                        # end all unlocks now
pgate policy set ssh-unlock 3600      # 1 hour; 0 asks for every signature; at most 86400
```

Anything that runs in an unlocked tab can use that key. An unlock also outlives a change in Proton Pass: after you change or trash a key there, run `pgate ssh lock`.

A key you move to the trash in Proton Pass is no longer offered once Passgate notices, at the next prompt for it. After restoring it, run `pgate ssh add` again. Passgate cannot tell for sure that a key was deleted for good or that its vault is gone; use `pgate ssh remove` then.

The first use of a key needs Proton to be reachable; later uses under the same unlock do not.

Check the line with `⌨` in the dialog: it should say `ssh · Apple · com.apple.ssh` (`ssh-keygen` for a commit), or name an app of yours. If all signing stops, look in `pgate audit tail`: `AgentSocketReplaced` means that something removed or replaced Passgate's agent socket. Find out which program did it before you restart Passgate with `launchctl kickstart -k gui/$(id -u)/nl.applab.passgate`.

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for the limits.

#### Sign git commits

```sh
git config --global gpg.format ssh
git config --global gpg.ssh.program /usr/local/bin/pgate-ssh-sign
git config --global user.signingkey ~/.ssh/passgate-github.pub
git config --global commit.gpgsign true              # optional: sign every commit
```

`--global` moves all your signing to Passgate at once. Leave it out to try one repository first. On GitHub, add the public key a second time, as a signing key. `pgate-ssh-sign` is installed next to `pgate`. Use its full path: git apps started from the Dock do not look in `/usr/local/bin`.

#### Not supported

- RSA, DSA, hardware (`sk-`) keys and certificates.
- Post-quantum keys, for now.
- Agent forwarding, and adding keys with `ssh-add`.
- Limiting an unlock to certain hosts.

### Shell completion

`pgate completions <shell>` prints a completion script for `bash`, `zsh`, `fish`, `elvish` or `powershell`. It completes commands, flags and file paths. It never completes vault or item names, because listing them needs Touch ID.

```sh
# zsh: any directory on $fpath; run `compinit` after adding it
pgate completions zsh > ~/.zsh/completions/_pgate
# bash (needs bash-completion)
pgate completions bash > ~/.local/share/bash-completion/completions/pgate
# fish
pgate completions fish > ~/.config/fish/completions/pgate.fish
```

Generate the script again after upgrading Passgate to pick up new commands.

### Using direnv

No plugin is needed. [direnv](https://direnv.net) exports the `pass://` references of a project as plain text, and `pgate run` resolves the references it finds in its environment:

```sh
# .envrc (or set `load_dotenv = true` in direnv.toml to load .env without one)
dotenv
```

```sh
direnv allow
pgate run -- npm run dev     # one Touch ID; no --env-file needed
```

- Put double quotes around a reference that contains a space: `API_KEY="pass://Local secrets/myapp/api-key"`. direnv refuses the line without them. `pgate env import` always writes them.
- `pgate run` asks for every reference in its environment, so inside the directory each run gets all secrets of the project.
- With `--env-file`, a value in the file wins over the one direnv exported.
- Do not resolve secrets in `.envrc` (`export API_KEY=$(pgate get …)`). Every program started from that shell would inherit the value, AI agents and install scripts included, until you leave the directory.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | error |
| 2 | usage error |
| 3 | denied (not approved, cancelled, timed out, rate limited, disabled by policy) |
| 4 | daemon not reachable |
| 5 | daemon failed verification: refusing to talk to it |
| 6 | vault, item or field not found |
| 7 | not logged in |
| 8 | invalid request |

### Policy

```
pgate policy show
pgate policy set grant-ttl 0        # every read prompts
pgate policy set allow-run false    # disable run/inject
pgate policy set allow-writes false
pgate policy set ssh-unlock 3600    # how long an SSH unlock lasts
pgate policy set prompt-sound Glass  # chime while a Touch ID prompt waits
pgate policy set prompt-sound-repeat 5  # repeat every 5 s until the prompt ends
```

Changing the policy needs Touch ID. The policy file is authenticated: if it is edited or deleted, the daemon falls back to the strictest policy.

| Setting | Default | Values |
|---|---|---|
| `grant-ttl` | 60 | 0 to 300 seconds |
| `allow-run` | true | `true`, `false` |
| `allow-writes` | true | `true`, `false` |
| `ssh-unlock` | 28800 (8 h) | 0 to 86400 seconds |
| `prompt-sound` | `off` | `off`, or a macOS system sound: Basso, Blow, Bottle, Frog, Funk, Glass, Hero, Morse, Ping, Pop, Purr, Sosumi, Submarine, Tink |
| `prompt-sound-repeat` | 0 | 0 (play once) or 5 to 55 seconds |

The sound plays only while the Touch ID dialog is on screen. The dialog closes when the 60 s approval timeout fires, and the sound stops with it.

## Security model in short

Protected against: any process running as you, including AI coding agents with full shell access, malicious packages and compromised dev tools. Read `docs/THREAT_MODEL.md` for the details and the limits:

- A secret handed to a process is in that process (and, with `run`, in the child's environment).
- An approved grant can be used by the same process until it expires.
- Anything in a tab with an unlocked SSH key can use that key. Any program can list your offered public keys and their comments without Touch ID.
- `ssh` cannot check that the agent it talks to is Passgate. A fake agent cannot get your keys, but it can pass requests on to Passgate, so check in the dialog which program asks.
- If you approve blindly, nothing protects you. Read the dialog.
- Root, kernel compromise, physical attacks on an unlocked Mac and a compromised Proton are out of scope.
- **The Proton Pass desktop app and browser extension are separate access paths. Passgate does not protect them.**
- If you change your enrolled fingerprints, the key becomes invalid: run `pgate logout` and `pgate login`. Passcode fallback is deliberately disabled.

## Status

Early release (0.4). macOS on Apple silicon only. A Linux backend is possible: see `docs/BACKENDS.md`. The manual hardware tests that are still open are listed in `docs/MANUAL_TESTS.md`.

## Documentation

- [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md): what Passgate protects against, and what it doesn't
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): the crates, the daemon and the trust boundaries
- [docs/decisions/](docs/decisions/): architecture decision records
- [docs/MIGRATION_FROM_PASS_CLI.md](docs/MIGRATION_FROM_PASS_CLI.md): moving from Proton's `pass-cli`
- [docs/RELEASING.md](docs/RELEASING.md): signing, notarizing and releasing, and the known licence risk
- [docs/MANUAL_TESTS.md](docs/MANUAL_TESTS.md): the hardware checks that CI cannot run

## License

GPL-3.0-or-later (required by Proton's `pass` library, which Passgate builds on). Some of Proton's upstream crates declare no licence; see [docs/RELEASING.md](docs/RELEASING.md#known-release-risks). Proton and Proton Pass are trademarks of Proton AG. This project is not affiliated with or endorsed by Proton AG.
