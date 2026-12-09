# Underseal client: design

The client is bytes + encrypt only. It pads the text's raw bytes, encrypts them, seals the question, sends, and
decrypts. The client holds no model, only bytes and encryption. Everything it receives is public. Secret keys never
leave the device. The wire format is `PROTOCOL.md`; `go test ./...` checks this client byte for byte against the golden vectors in `vectors/`.

## Layout

| Path | What |
|---|---|
| `internal/ckks` | CKKS: presets, ChaCha20 streams, CDT error sampler, BLAKE2b fresh seeds, NTT, encoder, keygen, server key, hb-digit-v1 placement, encrypt, payload frames, response open |
| `internal/pqc` | HPKE MLKEM1024-P384 (hybrid, KEM 0x0051, draft-ietf-hpke-pq-05) / HKDF-SHA384 / AES-256-GCM seal (`info = "underseal/v1 question"`); TLS 1.3, X25519MLKEM768 then SecP384r1MLKEM1024 (one hello each, never classical), fail closed; whole-body seal (body.go) |
| `internal/keyimage` | OpenSSH randomart (drunken bishop, 17x9), `us1:SHA256:` text form |
| `client` | Config, keystore, state, setup (preview/confirm), decide (`decide.go`: question checks, canonical JSON, answers), status, verify (last request on the wire) |
| `internal/mcp` | MCP stdio server (JSON-RPC 2.0, line-delimited) |
| `cmd/underseal` | `mcp`, `status`, `setup`, `signin`, `reset`, `hook`, `decide`, `verify`, `version` |
| `plugin/` | Claude Code plugin (`.claude-plugin/plugin.json`, `.mcp.json`, launcher, skill, `hooks/hooks.json`: prompt + Read checks, `/underseal:*` commands) |
| `mcpb/manifest.json` | `.mcpb` bundle manifest (binary server; in Desktop chat an advisory file check, not a gate) |
| `vectors/` | golden vectors for the served preset, the format checks and the question seal; each with a manifest (dtype, shape, SHA-256) |

## Wire

- **Frames**: u32 LE header length, then JSON `{"v": 1, "meta": ..., "arrays": [{dtype, shape}]}` written the way
  Python `json.dumps` writes it (`", "`/`": "`, ensure_ascii, float repr), then the raw little-endian arrays.
- **Server key**: the relinearization key cut to `relin_top`, the rotation keys `{step: top}` in step order, then the
  output key. Each switching key is a seed plus the bit-packed `b` rows of its live digits (PROTOCOL.md section 7).
- **Payload**: meta `{k, layout: "hb-digit-v1", cts: [{seed, level, scale}]}`, two ciphertexts a window (digits A
  then B), `k` and `scans` counting ciphertexts (the bill counts windows, k / 2). Each `c0` is sent as its subset
  (coefficients j = 0 mod 2^trace_k), bit-packed at its primes' widths, and `c1 = a` travels as its seed. A grouped
  request (below) adds `"scans": [ciphertexts of each state]` after `layout` (summing to `k`; absent for one state).
- **Grouped response**: for a grouped request, one frame `{"scans": n}` holding each state's response (below) as a
  `|u1` array, in request order; `ckks.SplitScans` splits it. One state: the response as is.
- **Response**: `c0`/`c1` as 48-bit values. The client opens them with the response secret `s'` (dimension 8192,
  modulus 2^48) and reads the first `M` slots: one score an option, which `client/decide.go` turns into the
  decision's fields (below).
- **Question block**: `POST /api/decisions` carries the sealed question block (HPKE to `GET /api/question_key`,
  pinned: config `question_key_sha256`, otherwise trust on first use per API URL; a changed pin is refused) as the
  body's first part: canonical JSON `{"model"?, "questions": {name: {"type", "instructions", "criteria"?}}}`
  (PROTOCOL.md section 10). `checkQuestions` runs the server's format checks first (`req_questions`, `req_qname`,
  `req_qtype`, `req_criteria`, `req_model`: ellie or ellie-<version>) and names the check and the question.
- **Canonical JSON** (`CanonicalJSON`): keys sorted bytewise at every depth, no whitespace, strings as UTF-8 with only
  `"`, `\` and control characters below U+0020 escaped (no HTML escaping, no `\u` for other characters), number text
  kept as given; duplicate keys, invalid UTF-8 and trailing data refused. Byte-identical to Python's
  `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)` (`TestQuestionBlockVector`). The state is
  not sent as JSON: `RenderState` (client/render.go) makes a string or one-string-field state its bare text; any
  other state is its own bytes as given (PROTOCOL.md "The state plaintext").
- **Decisions response** (`readDecisions`): frames meta `{model, order, answers, usage}` and one array a question in
  `order`, each that question's answer (a response, or a `{"scans": n}` group). Version and names come from each
  answer's own meta.
- **Probabilities**: the client rounds each decrypted score to 2 decimals (`Round2`, never the raw decryption) and
  takes the softmax over the question's options; each probability is rounded to 4 decimals. It is how the client
  presents the scores, not a calibration claim. `choice` = the top option and `confidence` its probability; `score` =
  sum p_i * i (1-based levels, 2 decimals) with `legend` {"1": first level, ...}; `noul` = P(yes).
- **TLS**: TLS 1.3 only, groups `pqc.Groups = [X25519MLKEM768, SecP384r1MLKEM1024]` (IANA 4588 then 4589), tried
  in that order with one transport per group, each hello offering its group alone (Go's crypto/tls ignores the order
  of `CurvePreferences`, so the order is set by which transport goes first). The next group is tried only when the
  server refuses the handshake (`pqc.Refused`: a handshake_failure or insufficient_security alert); the host is then
  remembered for the run, and the group the API took is kept in the state (`LastTLS`) and offered first by the next
  run (`pqc.Prefer`). `VerifyConnection` refuses any group outside `pqc.Groups`, and the group negotiated is recorded
  and shown in status and verify. Plain `http` is allowed only to loopback and private hosts (local test servers).
  Proxies only as CONNECT tunnels. The API is the only host the client talks to.
- **API edge**: it answers `403 tls_group` to a hello that is not TLS 1.3 or carries no post-quantum key share.
  `underseal check --tls` prints this client's first hello and the group `GET /api/plan` negotiated; exit 0 on 200
  over one of `pqc.Groups`.

### Request flow (`client.Decide`)

1. Load the device key from the keystore (one keychain read for the secret seed, the credential read alongside it)
   and check its key id against `state.json`'s; the full fingerprint is recomputed only when they differ or nothing
   is recorded. A key that does not match `state.json` and every registration raises a key-change alert and sends
   nothing.
2. The plan and the question key (its pin checked) come from `server.json` in the config folder: public data, fetched
   at sign-in and again when older than 24 h. When the server refuses a request as made for another plan or question
   key (a 400 format check other than the questions, the 413 window cap, a sealed body that does not open), both are
   fetched again and the request is encrypted and sent once more with new ids. `--timing` prints each phase on stderr.
3. The plan must name a preset and layout this client supports and carry an `input` equal to the client's layout
   filled for that preset; otherwise the client asks for an update. A device set up on an older preset is told to
   reset and set up again (not a key-change alert).
4. Encrypt the state with fresh OS randomness per request: the state plaintext (`stateBytes`) -> k = max(1,
   ceil(n / 256)) windows, the last zero-padded -> the layout's slots (`DigitPlace`, PROTOCOL.md section 11) ->
   encode at `in_scale` -> encrypt at `in_level` -> send the subset of c0.
5. `POST /api/decisions` with the sealed question block and the payload, then open the response and decrypt. The POST
   is streamed (`client/stream.go`): its Content-Length (`pqc.SealedLen`) is known before any ciphertext is
   computed, and each ciphertext goes out sealed as it is ready, in order (`ckks.EncryptInputTo`, `pqc.SealTo`). The
   bytes are the unstreamed body's (TestStreamSame). An answer before the body is through ends the request and the
   ciphertexts not begun are never computed. If the server answers that the
   server key is missing, the key is uploaded once more and the request retried.

**Grouping.** Decide calls with the same model and questions (the same question block bytes) that are pending at the
same moment (waiting while another request is in flight, or the states of one `DecideMany`) go out as one request:
each state from a fresh window, back to back (`ckks.TraceWindows`), up to `MaxScans` = 64 states a request. No call is
ever held back to wait for others. Each caller gets its own `Decision`; `Info.Windows` is its windows, `Info.Scans` the
states in that request, and `Usage.Tokens` its share of the request's tokens (by windows; the remainder on the first).
A caller that gave up is dropped before sending.

## Prompt hook (block only)

The plugin ships `hooks/hooks.json`: on UserPromptSubmit, Claude Code runs `server/underseal hook` (60 s timeout,
`onFailure: "block"`). The hook reads the prompt and the local files it @-references (relative to the session's cwd;
directories and non-files skipped). It sends each content not seen before as one grouped request (`DecideMany`, no model:
Ellie; one noul question
`"sensitive"` = `HookQuestion`, the API's sensitive-data check; each state `{"text": content}`) and blocks the prompt (`decision: block`) when the
answer flags sensitive data (`Answer.Flagged`), naming each item and what was found by the names the answer carries
(the client holds no table).
**Hash-once:** `hook-seen.json` in the config dir maps sha256(question name + question + content) to its flagged names
(newest `HookSeenMax` = 4096 kept); a content seen before sends nothing and gets the same answer. Failed checks are
never cached.

**Not set up** (no device key, or its sign-in not finished: local state only): the prompt or read goes through
unchecked; the session's first one shows "Underseal isn't set up yet. Type /underseal:setup.", the rest nothing. A
managed computer still joining blocks as below.

**Send anyway after a sensitive block:** the block reads "Underseal blocked this: sensitive data in <items>. Edit it,
or send it again unchanged to send anyway." (`BlockText`), with `suppressOriginalPrompt` so Claude Code leaves the
prompt out of the message. The warning's time goes in `hook-seen.json` under the submission hash (sha256 of the item
hashes: never the text); the same submission within `HookSendAnywayWindow` = 2 min goes through, once per warning. An
edit changes the hash. A block where some text's check failed is not sendable this way.

**Fail closed:** when the check cannot run (out of credits, rate limited, service unavailable or unreachable,
organization closed, key revoked, key change alert, an answer that cannot be read, an answer out of range, an internal
error, no answer within `HookTimeout` = 50 s) the prompt is blocked with "Not sent: Underseal couldn't check this
prompt (<cause>)." and one line with the fix (`FailReason`, `NotSent`). `hooks.json` sets `onFailure: "block"`, so a
hook that crashes or passes the 60 s plugin timeout blocks too; the hook answers by 50 s whatever the check is doing.
A prompt holding text the check blocked is blocked for that text even when the new text's check fails. The plugin's
own commands typed alone (`HookCommands`: `/underseal:setup`, `/underseal:allow`, `/underseal:status`,
`/underseal:verify`, no arguments) pass unchecked, so setup works while prompts are blocked.

**Range check** (PROTOCOL.md section 12). Every decrypted answer is checked before it is read (`ckks.OutCheck` inside
`OutOpen`): each slot finite, |real| < L, |imaginary| ≤ L / 16, L = 2^47 / the response's scale. L is the answer's own
public scale. An answer out of range is that answer's `{"error"}` and the call fails (`DecideMany` returns an error
wrapping `*ckks.RangeError` with every decision, the in-range answers read; the error never carries a decrypted
value). The hook blocks with "Not sent: Underseal couldn't check this prompt (the check's answer was out of range)."
and "Remove unusual characters (long runs of symbols or control characters) and send again." It is a failed check,
not a sensitive block: a flag among the request's in-range answers still blocks as sensitive data, and nothing from a
request with an answer out of range enters the hash-once cache.

**Safety refusal**: a 403 with `"check": "safety"` refuses the whole request, naming the question. The hook blocks the
prompt and the read hook denies the file ("the request was refused for safety (question ...)", "This request can't be
sent; change what it asks."), and it is never sendable anyway, whatever the org setting says.

**Send anyway** (org setting, default off): only when the cached org setting (`state.json` `org`: from
`POST /api/keys/{id}/ready`'s `allowSendAnyway` and every `/api/decisions` answer's `X-Underseal-Allow-Send`; unknown,
another API URL, older than `OrgMaxAge` = 7 days or future-dated = off; cleared on reset and on any 401) allows it, the
block adds "To send it anyway, submit the same prompt again within 10 minutes (Underseal tries once more first)." and
records sha256 of the submission (the item hashes of the prompt and its @-files, in order) in `hook-override.json` for
`HookOverrideWindow` = 10 min. Submitting the same prompt again runs the check once more; only if it fails again does
the prompt go, once, with "Sent without an Underseal check (<cause>), as your organization allows." Never eligible: a
submission with any item the hash-once cache holds as blocked. An unchecked send never enters the hash-once cache. A
prompt blocked for sensitive data has no override.

## File check and Claude Desktop

**Read hook** (`client/hookread.go`). `hooks.json` adds `PreToolUse` with matcher `Read` (60 s, `onFailure: "block"`),
the same `underseal hook` command. The client reads `tool_input.file_path` itself (raw bytes, no parsing) and checks it
through the prompt path: one encrypted request, the same hash-once cache (so a file checked as an @-file or by
`check_file` is not sent again). Answers, all `hookSpecificOutput.hookEventName = "PreToolUse"`:
- clean: nothing (the read goes on);
- flagged: `permissionDecision: "deny"`; to Claude: "Underseal blocked reading <path>: it holds sensitive data
  (<names>). Don't read it another way; tell the person, who can remove the data and ask again."; to the person
  (`systemMessage`): "Underseal blocked Claude from reading <path>: sensitive data (<names>)." Never askable;
- the check cannot run (every fail-closed cause, plus an image or PDF, an unreadable file): deny; to Claude:
  "Underseal couldn't check <path> (<cause>), so it was not read. Tell the person; don't read it another way."; to
  the person: "Not read: Underseal couldn't check <path> (<cause>)." and the fix line. When the org allows sending
  anyway, and the permission mode puts prompts in front of a person (`default`, `acceptEdits`, `plan`, or no mode
  given), `permissionDecision: "ask"` instead: "Underseal couldn't check <path> (<cause>). Your organization allows
  reading it unchecked: let Claude read it?". In `bypassPermissions`, `auto` and `dontAsk` the answer stays deny;
- not a regular file (missing, a directory): nothing; Read itself refuses it.

**Size** (`HookFileMax` = 256 KB). A file at or under it is checked whole, and every ranged read of it hits the cache.
A larger file is checked on exactly the lines the Read asks for (`offset` 1-based first line, `limit` count, no limit:
to the end) when those fit; a read of more is denied with "read it in parts of at most 256 KB with offset and limit
(each part is checked)", to Claude only. A past-the-end offset sends nothing.

**@-files** follow the same rules: an image or PDF, a file over 256 KB, or one the client cannot open is a
check-failed item of the prompt, so the org "send anyway" rule applies; flagged text alongside it still blocks as
sensitive.

**Hook start-up failures** (`HookFailed`, `cmd/underseal`): not set up, unreadable hook input or a crash block a
prompt or deny a read, in the event's own shape.

**Claude Desktop.** The Code tab is Claude Code: the plugin's hooks run there as above (local sessions). Desktop chat
ignores plugin hooks and no MCP server sees chat messages or attachments, so there is no gate there. What ships for it:
- `check_file` (MCP tool, in the `.mcpb` extension): checks one local file when asked, returns only the verdict (never
  the contents), and every answer ends "This is a check you asked for, not a gate: Underseal does not check Claude
  Desktop chat messages or attachments." A file over 256 KB is reported as too large.
- the `.mcpb` description says "Advisory, not a gate" and points to the plugin for automatic checks.
- the plugin's `api_url` option (and the `.mcpb`'s) has a default, because Cowork ignores a plugin MCP server whose
  `${user_config.*}` has no default.

## What the client receives

| Item | Where it comes from |
|---|---|
| question key, plan (incl. `input`), key plan | the API (public) |

No model assets: nothing model-shaped is compiled in, downloaded or read from disk. The binaries know the preset
parameters only, and those are public.

## Key UX

- **Setup asks once, and nothing happens before Allow.** `setup` makes the candidate key in memory only and returns
  the text, the key image, the `us1:SHA256:` form and where the key will live: "Underseal will create an encryption
  key on this device. It never leaves this machine; only its public half is registered with your account." The setup
  text also says plainly that a lost key cannot be recovered. If the MCP client declares `elicitation`, the server
  sends `elicitation/create` with a boolean `allow`. Otherwise it returns a confirm token, valid for 15 minutes and
  held in process memory, and the skill tells Claude to ask the user and call back only on an explicit yes.
- **Fingerprint.** The image is OpenSSH randomart over SHA-256, titled `[UNDERSEAL KEY]` / `[SHA256]`. It matches
  `ssh-keygen -lv` on 4 test keys (3 ED25519, 1 RSA 3072). The text form is `us1:SHA256:<base64 unpadded>`. The hash
  is over the device's public identity: the output (response) key's wire form with its preset and seed. That key is
  part of every server key the device uploads and is deterministic per device, so the same image appears in the
  account key list.
- **Keystore.** The OS keychain via `github.com/zalando/go-keyring`, in pure Go: macOS execs `/usr/bin/security`;
  Windows uses Credential Manager (wincred); Linux uses Secret Service over D-Bus.
  - Linux with no Secret Service (a server, a container, SSH only): the key file store
    (`internal/keystore/keyfile.go`), chosen at setup only when the keychain does not answer. One file per item,
    `$XDG_CONFIG_HOME/underseal/keys/<tag>/` (default `~/.config/...`): the folder 0700, each file 0600, owned by
    this user, holding the value and a hash of the machine id (`/etc/machine-id`). A file another user can read, a
    looser folder, a symlink, someone else's file, or a file made on another computer is refused, never read. A key
    set up in the keychain never moves to a file.

  The stored item is the 32-byte master; every key derives from it. It is never exported or imported and never leaves
  this computer.
  - **macOS tradeoff:** the Keychain item's ACL trusts `/usr/bin/security`, so any process running as the same user
    can read it without a prompt. A per-app ACL needs Security.framework calls; that is not done. The real-keychain
    round trip has an opt-in test (`UNDERSEAL_TEST_KEYCHAIN=1`).
- **Status** (`status`, `/underseal:status`, `underseal status`) shows the key image and text form, where the key
  lives and when it was created; the registration per key set; the preset facts (ring dimension, log2 QP, secret and
  error distributions, response key, question layer, transport); the TLS group of the last request; the API URL; and
  any key-change alert.
- **Server key file** (`underseal setup --server-key-file <file>`) is setup for a computer that cannot open the
  console. The key is made and kept exactly as by setup; the server key alone (it cannot decrypt) goes to a new file
  instead of being uploaded, and the client prints `<console>/keys/new?code=<code>` with the key picture and
  fingerprint. The console's upload approves the code; the client's device-code poll gets the credential and it polls
  `/ready` until the upload lands. No secret material is ever written, exported or imported.
- **Verify** (`verify`, `/underseal:verify`, `underseal verify`) shows the last `/api/decisions` request byte for byte
  as it went into TLS, so the user can check the wire themselves:
  - the endpoint, the TLS group, the device key's fingerprint and image, and the headers (the credential's value is
    neither kept nor shown);
  - each body field with its byte range and size: the sealed-question length, the sealed question (head), the public
    ciphertext header (in full up to 400 characters), and the ciphertext (hex and base64 head, sha256), plus the
    body's total size and sha256;
  - a search of every byte (body and header lines) for each text as UTF-8, UTF-16LE/BE, base64 and base64url (each
    alignment), hex, and any 32-byte piece (Rabin-Karp), ending in `plaintext found: no` (or `YES` with the offset);
    strings under 8 bytes are not searched, since they turn up by chance in megabytes of ciphertext;
  - the honest split: "Sent readable: your questions" (sealed, so only the Underseal server opens it), "Sent
    encrypted: your state", and what else the server sees (sizes in 256-byte windows, the time).

  The body crosses the wire sealed whole to the server's question key (`internal/pqc/body.go`, PROTOCOL.md section
  11). Decide keeps the last request in the config dir, `last-request.bin` (the exact inner body),
  `last-request.sealed` (the bytes as sent) and `last-request.json` (the record above: no text, no credential), all
  0600, replaced by every request. The text is searched for while it is in memory, before sending, and is never kept;
  `--search` looks for any string in the kept bytes, and `--save <file>` writes the raw body for other tools. With no
  request yet, verify builds a demo request on a sample text with the device key (a throwaway key when not set up)
  and the server's public plan and pinned question key, and does not send it.
- **Key-change alert.** The client compares the key in the store with `state.json`'s fingerprint and with each
  registration's fingerprint. On a mismatch, or when the key is missing, it shows the old and new images side by side
  and makes no request.
- **Lost key.** There is no recovery: `underseal reset`, then set up again.

## Auth (device flow, PROTOCOL.md section 3)

1. `underseal setup` (or the MCP `setup` tool) makes the key, then `POST /api/device` {hostname, fp, keySet, bytes, crc32c}
   → {deviceCode, userCode, url, interval}.
2. It prints the code and opens the browser (`UNDERSEAL_NO_BROWSER=1` turns that off); the user signs in and approves
   after checking the picture.
3. It polls `POST /api/device/token` → {credential, keyId, uploadUrl}, stores the credential in the keychain next to the
   master key, uploads the server key and calls `POST /api/keys/{id}/ready` (with `--server-key-file` the console
   uploads it and the client polls `/ready` until it lands).
4. Every `/api/decisions` carries `Authorization: Bearer us1_…` and `X-Underseal-Req`; a 429 is retried twice with the
   same reqId. `underseal signin` repeats the flow for an existing key.

## Managed roll out

An admin adds one script per OS from the console's Roll out page to their device manager. It writes Claude Code's
`managed-settings.d/underseal.json`: our marketplace, `enabledPlugins` `underseal@underseal: true` (the plugin installs
at the next session and the person cannot turn it or its hooks off), and `env.UNDERSEAL_ENROLL_TOKEN`.

- **Token** (`client/enroll.go` `EnrollToken`): the env first (a `${...}` placeholder is none), else the managed
  settings files themselves (`managed-settings.json`, then the `managed-settings.d/*.json` drop-ins in name order, the
  last one wins), so the Desktop extension finds it too.
- **Join** (`Client.Enroll`, `underseal enroll`): already set up -> nothing. Else, under `enroll.lock`: make the secret
  key with no prompt (an existing key from an unfinished setup is reused and its unfinished sign-in dropped), the
  server key for the current plan, `POST /api/enroll`, store the credential, `PUT` the server key, `/ready`. The
  outcome is one line in `enroll.json` (shown by `underseal status` as "Roll out: ..."); the token's id part is kept
  in `enroll.token` (never the secret).
- **When:** the plugin's `SessionStart` hook runs `underseal enroll --kick`, and the MCP server does the same at start:
  each starts `underseal enroll` detached when there is a token and no key (quiet, never waits).
- **Prompt and file-read hooks:** with a token and no key, both hooks block with "this computer is still joining your
  organization" / "Try again in a minute.", or after a failed join with its one line; it starts the join again when
  none runs and the last one failed for a passing reason (unreachable, 429, 5xx) more than a minute ago, or the token
  changed. A token problem (not valid, replaced, off, org full) waits for the admin's new file. The org's "allow send
  anyway" setting is never on for a computer that has not joined, and nothing in the managed file can turn it on.

Messages (one line each): joined "This computer joined your organization. Underseal is on."; already "Underseal is
already set up on this computer."; not valid / replaced / off "... Ask your admin to push the current script from the
Roll out page." (off: "... or type /underseal:setup to set it up yourself."); org full "Your organization has reached
its limit of computers. Ask your admin."; busy "Many computers are joining right now. Underseal will try again in a few
minutes."; offline "Couldn't join your organization (service unreachable). Check this computer's internet connection,
then try again in a minute."

## Releases: reproducible

- `tools/build.sh` builds static pure-Go binaries for darwin-arm64/amd64, linux-amd64/arm64 and windows-amd64, using
  `CGO_ENABLED=0 -trimpath -buildvcs=false -ldflags "-s -w -buildid= -X ...Version"`. Two consecutive builds produce
  identical `SHA256SUMS`. The Go toolchain is pinned with `toolchain` in `go.mod`. It refuses a dirty tree and writes
  `dist/COMMIT` (in `SHA256SUMS`); `tools/build.sh check` rebuilds at HEAD and compares dist/ and the plugin's
  binaries (the release check).
- The release version is `plugin/.claude-plugin/plugin.json`'s `version` (it pins plugin users until it changes);
  `mcpb/manifest.json` and `client.Version` (the binary's default) must carry the same one: the build refuses a manifest
  mismatch and `TestVersionOneSource` checks all three and the newest CHANGELOG heading.
- The release (`dist/`): the five binaries; `underseal-<version>.tar.gz`, the committed tree plus the plugin's `server/`
  filled with the binaries and the licences in the plugin folder, so a marketplace added from it installs a working
  plugin; `underseal-<version>.mcpb`, the same `server/` tree with the manifest, icon and licences; `SHA256SUMS` over all
  of them. Both archives are written by `tools/pack` (entries sorted, every time stamp the commit's time, fixed modes),
  so the whole release is byte-reproducible.
- **Signing: not in 1.0.** `SHA256SUMS` is the integrity record. On macOS the normal install paths leave the binaries
  without `com.apple.quarantine`, so Gatekeeper does not stop them:
  - Plugin from a git repo (`claude plugin marketplace add <repo>`): git writes the files, the plugin cache copy keeps
    them clean, and the binary runs.
  - `.mcpb`: unpacked by `@anthropic-ai/mcpb` from a quarantined download, the files carry no quarantine.
  - Not clean: a release `.tar.gz` downloaded with a browser and unpacked by hand. The unpacked files are quarantined,
    a local-folder `marketplace add` copies that into the plugin cache, and the unsigned binary is blocked (it hangs).
    Clear it first: `xattr -dr com.apple.quarantine <folder>`.
  `dist/SIGNING-STUB` marks unsigned output.

## Known limits

- Windows launcher: `server/underseal` resolves to `server/underseal.exe` because libuv appends `.com`/`.exe` to an
  extension-less name; a hook run by Git Bash that lands on the `server/underseal` script is handed to `underseal.exe`
  by the script.
