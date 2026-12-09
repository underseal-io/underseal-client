# Underseal client

Encrypts a state (plain text as `{"text": "..."}`, encrypted as its bare bytes; any other data as its own bytes, never rewritten) on this device, sends it to the Underseal API
(`POST /api/decisions`) with the questions sealed, and decrypts the answers. The server only sees ciphertexts. The
secret key never leaves this device. This is a single static binary with nothing else to install.

## Install

**Claude Code plugin** (checks your prompts, the files you @-mention and the files Claude reads, and blocks sensitive
data before it is sent):

```
claude plugin install underseal --marketplace underseal-io/underseal-client
```

One command (Claude Code v2.1.292 or later): it adds this repository's marketplace and installs the plugin. Instead
of the GitHub name, `--marketplace` also takes a git URL or a local folder (the published repository, or the release
`underseal-<version>.tar.gz` unpacked; on macOS run `xattr -dr com.apple.quarantine <folder> 2>/dev/null || true` on a
browser download first): its plugin carries the built binaries. The plugin is not on Claude's public marketplace.
Then type `/underseal:setup` in Claude Code: it shows the key image and asks you to Allow, then you approve this
computer in the browser. Until setup is done, prompts are not checked; each session says so once ("Underseal isn't
set up yet. Type /underseal:setup."). From a source checkout, run `tools/build.sh` first: in source the binaries are
built, not committed.

A blocked prompt says why: "Underseal blocked this: sensitive data in your prompt (<categories>). Edit it, or send it
again unchanged to send anyway." Sending the same prompt again unchanged within 2 minutes sends it.

**xAI Grok Build** (the `grok` terminal UI, 2.0.15 or later): the same plugin, the same hook, the same block text and
send-anyway rule. Grok reads Claude Code plugins, so if the plugin is installed in Claude Code there is nothing more
to do. Without Claude Code, install it into Grok from a local copy of this repository's plugin (the published
repository or the release `.tar.gz` unpacked, with its binaries):

```
grok plugin install <folder>/plugin --trust
```

Grok runs the plugin's hook before each prompt reaches the model and before each file read, and honours its block.

**OpenAI Codex CLI and app:** the same plugin, same block text and send-anyway rule. Codex reads this repository's
marketplace and runs the same prompt hook (the binary knows Codex's hook input by its `turn_id`):

```
codex plugin marketplace add <this repository, a git URL or a local folder>
codex plugin add underseal@underseal
```

Then start `codex`, type `/hooks` and trust the Underseal hooks (Codex skips a plugin's hooks until you trust them,
and again after an update changes them). Set up in a terminal: `"<plugin root>/server/underseal" setup` (Codex has no
`/underseal:*` commands, so the not-set-up notice and every fix name this command with the installed path). Codex checks the
prompt and its @-files; the Read-file check is Claude Code's only (Codex has no Read tool). Tested on Codex 0.173
(macOS); Windows not yet.

**Claude Desktop extension:** open `underseal-<version>.mcpb` (from `tools/build.sh`, in `dist/`). In Desktop chat it is
an advisory file check you ask for, not a gate.

**Command line, macOS and Linux:** build from source. It needs Go 1.26 or later; Go fetches the exact toolchain that
`go.mod` pins.

```
git clone https://github.com/underseal-io/underseal-client && cd underseal-client && go build -o underseal ./cmd/underseal
sudo mv underseal /usr/local/bin/underseal
underseal setup
```

**Windows** (PowerShell):

1. Copy `underseal-windows-amd64.exe` to a folder of your own, for example `$HOME\bin`, and rename it `underseal.exe`.
2. Add that folder to your PATH once:
   `[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$HOME\bin", "User")`,
   then open a new PowerShell.
3. Run `underseal setup`.

The exe is not signed yet. If Windows shows "Windows protected your PC" (SmartScreen) when you open it, click **More
info**, then **Run anyway**. If a browser download is blocked from running, run `Unblock-File $HOME\bin\underseal.exe`
first. The key goes to Windows Credential Manager.

## Use

```
underseal setup                                  # shows the key image, asks before creating the key, then approve in the browser
underseal setup --server-key-file server-key.bin # for a computer that cannot open the console: upload the file there
underseal status                                 # key image, where the key lives, last TLS group; exit 1 if not ready
echo '{"state":{"text":"I was charged twice"},"questions":{"billing":{"type":"noul","instructions":"Is this about billing?"}}}' | underseal decide
underseal verify [--search "<text>"] [--save request.bin]   # the last request byte for byte; searches it for your text
underseal feedback --json '{"question":{"type":"noul","instructions":"Is this about billing?"},"answer":"yes","correct":"no"}'
                                                 # report a wrong answer (shows what is sent, asks first; never your text)
underseal reset                                  # delete this device's key (no recovery)
underseal version
underseal mcp                                    # MCP server on stdio (Claude starts this)
```

Question types: `choice` (`criteria`: an object of option to description), `score` (`criteria`: 2 to 10 levels,
lowest first) and `noul` (yes/no; `criteria` absent or `{"true": what yes means, "false": what no means}`). `underseal` with no arguments lists every command.

After you approve the computer, setup uploads its server key once (about 315 MB; it computes on encrypted data and
cannot decrypt), typically in a few minutes, showing the size, progress, speed and time left.

If setup stops after creating the key (for example the server is unreachable), run `underseal setup` again: it keeps
the key and carries on with signing in, with nothing to clean up.

In Claude Code: `/underseal:setup`, `/underseal:allow`, `/underseal:status`, `/underseal:verify [text]`. The plugin's
tools are `setup`, `status` and `verify`; it blocks, it does not answer other questions (`check`, `check_file` and
`feedback` are the Desktop extension's and the CLI's).

## Configuration

From the environment, or `config.json` in `UNDERSEAL_HOME` (default: your user config dir, under `underseal/`):

- `UNDERSEAL_API_URL`: optional (default `https://api.underseal.io`)
- `UNDERSEAL_QUESTION_KEY_SHA256`: optional pin of the server's question key
- `UNDERSEAL_CA_FILE`: optional extra CA (PEM), only for an API on this computer
- `UNDERSEAL_DEVICE_NAME`: optional (default the hostname)
- `UNDERSEAL_ENROLL_TOKEN`: set by your device manager for a managed roll out

Keys are kept in the OS keychain (macOS Keychain, Windows Credential Manager, Linux Secret Service). On Linux with no
Secret Service (a server, a container, SSH only), setup keeps the key in a file only you can read instead
(`~/.config/underseal/keys/<id>/device-key`, mode 0600 in a 0700 folder), bound to this computer. The secret key is
never exported and never leaves the computer that made it; `underseal status` shows where it lives.

## Build and test

```
go vet ./... && go test -race ./...
tools/build.sh          # into dist/ (needs a clean tree): the five binaries, underseal-<version>.tar.gz (the
                        # release: source + plugin with binaries), underseal-<version>.mcpb, SHA256SUMS
tools/build.sh check    # rebuild the whole release at HEAD and compare byte for byte (every output is reproducible)
tools/build.sh licenses # regenerate THIRD_PARTY_LICENSES after a dependency change
```

The version is one value: `plugin/.claude-plugin/plugin.json`, `mcpb/manifest.json` and `client.Version` must agree
(`TestVersionOneSource`). `PROTOCOL.md` is the wire format, `DESIGN.md` the design, `CHANGELOG.md` the changes.

## Licence

MIT License (`LICENSE`); third-party attributions in `NOTICE`. Third-party licences of everything compiled into the binaries:
`THIRD_PARTY_LICENSES`. Releases are not code-signed; check downloads against `SHA256SUMS`.
