# Underseal protocol

This is everything a client needs to talk to the Underseal API: the transport, sign-in, the encryption parameters,
the key pair, the server key file, the sealed question, the request and response bytes, decryption, billing and
errors. This repository's Go client is the reference implementation; where a rule is easier to read as code, the
client file that implements it is named.

The API serves the preset **h16-g20-a31-l22**, and this client makes h16-g20-a31-l22 keys
(`internal/devkey/devkey.go`). A new client should read the preset from `GET /api/plan` and implement
h16-g20-a31-l22.

Contents:

1. [Transport](#1-transport)
2. [Endpoints](#2-endpoints)
3. [Sign-in (device flow)](#3-sign-in-device-flow)
4. [CKKS parameters](#4-ckks-parameters)
5. [Randomness](#5-randomness)
6. [The key pair](#6-the-key-pair)
7. [The server key file](#7-the-server-key-file)
8. [Fingerprint and key picture](#8-fingerprint-and-key-picture)
9. [Make a key pair without our client](#9-make-a-key-pair-without-our-client)
10. [The sealed question](#10-the-sealed-question)
11. [The request](#11-the-request)
12. [The response and decryption](#12-the-response-and-decryption)
13. [Billing](#13-billing)
14. [Errors and retries](#14-errors-and-retries)
15. [Test vectors](#15-test-vectors)
16. [Checks](#16-checks)

## 1. Transport

- HTTPS only, TLS 1.3 only, and a post-quantum hybrid key exchange only (draft-ietf-tls-ecdhe-mlkem). The client
  tries **X25519MLKEM768** first (IANA group 4588, ML-KEM-768 + X25519) and, if the server refuses that
  handshake, **SecP384r1MLKEM1024** (IANA group 4589, ML-KEM-1024 + P-384). Each hello offers one of the two alone; a
  classical group is never offered, and a connection that negotiated anything else is refused
  (`internal/pqc/pqc.go` `Groups`, `TLSConfig`, `Client`). A host that refused the first group gets the other straight
  away for the rest of the run, and the group the API took is kept with the client's state, so the next run offers it
  first: one connection a request.
- **The API negotiates X25519MLKEM768.** The question and the request body do not rely
  on this layer: both are sealed to the server with HPKE MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM
  ([section 10](#10-the-sealed-question) and [section 11](#11-the-request)), and the data itself stays encrypted under
  the FHE key.
- Plain HTTP is allowed only to loopback in a release build (`internal/pqc/pqc.go` `IsPrivate`), for a local server.
- A proxy is used only as a CONNECT tunnel, so TLS stays end to end (`internal/pqc/pqc.go` `proxy`).
- The API host answers `403` with `"check": "tls_group"` to a connection that is not TLS 1.3 or whose ClientHello
  carries no post-quantum key share (a classical-only hello).
- **The body is sealed too.** A `/api/decisions` body travels sealed to the server's question key
  ([section 11](#11-the-request)), so any proxy or relay on the way sees only ciphertext.
- **Stacks.** Any TLS 1.3 stack that sends an X25519MLKEM768 key share works today, for example:

  | Stack | Setting |
  |---|---|
  | This client | nothing to set; `underseal check --tls` shows its hello and the group the API negotiated |
  | curl 8 on OpenSSL 3.5 or later (e.g. Homebrew curl; not macOS `/usr/bin/curl`, whose LibreSSL has no ML-KEM) | `curl --curves X25519MLKEM768 ...` |
  | `openssl s_client`, OpenSSL 3.5 or later | `openssl s_client -groups X25519MLKEM768 -connect api.underseal.io:443` |
  | Go 1.24 or later, `net/http` | `TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}` |

  Not supported: classical-only hellos (macOS `/usr/bin/curl`, older OpenSSL, GnuTLS). A proxy that terminates TLS
  replaces the hello with its own and must itself send a post-quantum key share.
- **Check your stack.** `python3 tools/check.py --tls` and point your client once at `https://localhost:9443/`
  ([Checks](#16-checks)): it prints your hello's JA3 string and MD5 and which of the two groups it offers.
  `underseal check --tls` does the same for this client and also connects to the API and prints the group.

## 2. Endpoints

| Method and path | Auth | Body | Answer |
|---|---|---|---|
| `GET /api/plan` | none | none | the public key plan (JSON, [section 4](#plan)); any PQ client can read it, e.g. `curl https://api.underseal.io/api/plan` |
| `GET /api/question_key` | none | none | `{"kem", "kdf", "aead", "info", "key", "sha256"}` |
| `POST /api/device` | none | JSON | starts sign-in ([section 3](#3-sign-in-device-flow)) |
| `POST /api/device/token` | none | JSON | polls sign-in |
| `POST /api/enroll` | none (roll out token in the body) | JSON | joins a managed computer without the browser ([section 3a](#3a-managed-roll-out)) |
| `PUT <uploadUrl>` | the URL | the server key file | stores the server key |
| `POST /api/keys/{id}/ready` | Bearer | `{}` | activates the key: `{"status": "active", "fp", "allowSendAnyway"}` |
| `POST /api/keys/{id}/upload` | Bearer | `{}` | after a 409 `key_missing` only: `{"uploadUrl", "bytes"}` for the same key's same server key file (PUT it, then `/ready`); 409 `key_present` if the server still has it, 409 `key_state` while the key is not active or is being rotated ([section 14](#14-errors-and-retries)) |
| `POST /api/keys/{id}/rotate` | Bearer | `{"keySet", "bytes", "crc32c"}` | a new server key under the same key id: `{"uploadUrl"}` (PUT it, then `/ready`); the old one serves until then |
| `POST /api/keys/{id}/credential` | Bearer | none | swaps the credential to the current signing version: `{"credential"}` |
| `DELETE /api/keys/{id}` | Bearer | none | revokes the key: `{"status": "revoked"}` |
| `POST /api/decisions` | Bearer | binary | one decision: named questions about one or more states ([section 11](#11-the-request)) |
| `POST /api/reviews` | Bearer | sealed JSON | asks a person at Underseal to review a refused question: `202 {"id", "status": "pending"}` ([section 14a](#14a-review-of-a-refused-question)) |
| `GET /api/reviews/{id}` | Bearer | none | `{"id", "status", "reason"?}` |
| `POST /api/feedback` | Bearer | JSON | reports a wrong answer, the question sealed, with `"consent": true` (else `428`): `201 {"id"}` ([section 14b](#14b-feedback-on-a-wrong-answer)) |
| `GET /api/feedback` | Bearer | none | the organization's feedback, newest first: `{"feedback": [...]}` |
| `DELETE /api/feedback/{id}` | Bearer | none | deletes one item: `{"id", "deleted": true}`; 404 for another organization's or a missing item |

Our client sends `Authorization: Bearer <credential>` and `User-Agent: underseal-client/<version>`.

## 3. Sign-in (device flow)

The flow follows RFC 8628. The secret key never leaves the computer. Only the server key is uploaded.

1. Make the key pair locally ([section 6](#6-the-key-pair)) and the server key file for the current plan
   ([section 7](#7-the-server-key-file)).
2. `POST /api/device` with JSON `{"hostname", "fp", "keySet", "bytes", "crc32c"}`:
   - `fp`: the fingerprint, `us1:SHA256:` plus 32 bytes in base64 ([section 8](#8-fingerprint-and-key-picture)).
   - `keySet`: the plan's `key_set`.
   - `bytes`: the server key file's size. It must equal the plan's `key_bytes`.
   - `crc32c`: CRC32C (Castagnoli) of the file, as base64 of the 4 big-endian bytes (`internal/devkey/devkey.go`).

   The answer is `{"deviceCode", "userCode", "url", "interval": 5}`. The code expires after 900 s.
3. Show `userCode` and `url`. The person approves the computer in the console. Or, on a computer that cannot open the
   console, they upload the server key file on the Keys page with that code.
4. Poll `POST /api/device/token` with `{"deviceCode"}` every `interval` seconds:
   - `{"status": "pending"}`: keep polling.
   - `400 slow_down`: add 5 s to the interval.
   - `403 access_denied`: the person said no.
   - `400 expired_token`: start again.
   - Approved: `{"credential", "keyId", "uploadUrl"}`, once.
5. `PUT` the server key file to `uploadUrl` with `Content-Type: application/octet-stream`, unless it was uploaded in
   the console.
6. `POST /api/keys/{keyId}/ready` with the credential. `409` means the stored file does not match the declared size and
   CRC32C yet; a computer whose key was uploaded in the console polls this until it answers 200. The 200 answer
   carries `"allowSendAnyway": true|false`, the organization's "allow send anyway" setting
   ([section 13a](#13a-organization-setting-allow-send-anyway)).

Keep the credential like a password. Our client keeps it in the OS keychain.

## 3a. Managed roll out

An organization's admin can put the client on every computer from a device manager (console page **Roll out**). The
script writes Claude Code's managed settings, which carry the org's enrollment token in `env.UNDERSEAL_ENROLL_TOKEN`:
`ue1_` + 12 base62 + `_` + 32 base62. The token can only add computers to that org; it is not a credential.

1. Make the key pair locally and the server key file, as in step 1 of section 3. No person approves anything.
2. `POST /api/enroll` with `{"token", "hostname", "osUser", "fp", "keySet", "bytes", "crc32c"}` (fields as in section 3;
   `osUser` is the computer's user name, shown on the console's Keys page). The answer is
   `{"credential", "keyId", "uploadUrl"}`.
3. Steps 5 and 6 of section 3: `PUT` the server key, then `POST /api/keys/{keyId}/ready`.

Errors (`{"error": "<code>: <text>"}`): `401 enroll_token` (not a valid token), `401 enroll_replaced` (the org made a
newer token), `401 enroll_off` (roll out is off), `409 enroll_full` (the org's computer limit), `429 enroll_busy` (the
org's hourly limit; `Retry-After`), `400` (bad fields, or a server key not of the current plan: make it again).

The managed settings never set the "allow send anyway" setting ([section 13a](#13a-organization-setting-allow-send-anyway)):
only the server's answers do.

## 4. CKKS parameters

RNS-CKKS with one prime per level. Source of truth: `internal/ckks/params.go`.

| | h16-g20-a31-l22 |
|---|---|
| Ring degree N | 2^16 = 65536 |
| Slots | 32768 |
| Q primes (levels 0..22) | 23 |
| Special primes P | 16 |
| Key-switch gadget | per key, logQP ≤ 888 (below) |
| Default scale | 2^31 |
| Scaling prime sizes, level 2 up | 31 x21 |

A preset with no size list takes every scaling prime at the default scale's size.

Also:
- 2 base primes, the largest NTT primes below 2^31.
- Secret: uniform ternary, no fixed Hamming weight.
- Error: discrete Gaussian, sigma 3.2, cut at [-20, 20], 64-bit CDT (`internal/ckks/cdt.go`).
- Every prime is 1 mod 2N and below 2^31.

**How the primes are found** (`internal/ckks/params.go`):
1. Base: the 2 largest NTT primes below 2^31 (`nttPrimesBelow`).
2. Scaling: for each distinct size b in the size list, largest first, take `count(b)` primes nearest to 2^b,
   alternating above and below and skipping primes already used (`nttPrimesNear`); the walk below starts under 2^31
   when 2^b is 2^31. Then assign them in list order.
3. Special: the next NTT primes below 2^31, not already used.

The primes, in pid order:

```
Q (23): 2147352577 2146959361 2146041857 2144468993 2142502913 2135818241 2135162881 2135031809 2134638593
        2132279297 2130706433 2130444289 2128740353 2126118913 2125725697 2121793537 2120482817 2119303169
        2117468161 2114977793 2114191361 2113929217 2113011713
P (16): 2112225281 2109603841 2108817409 2107506689 2107113473 2106458113 2102788097 2102132737 2100953089
        2099249153 2098593793 2096889857 2095710209 2095054849 2094661633 2094530561
```

Every key's Q_top plus its special prefix stays ≤ 888 bits (256-bit security at N = 2^16).

**Per-key gadget** (`params.go` `gadgets`, `SplitByBits`). Each key cut to `top` has its own digits and special
primes: for d = 1, 2, ..., top + 1, split Q pids 0..top into d runs that minimise the largest run's log2 sum (ties: the
smaller list of sums, sums rounded to 9 decimals); need = that largest sum + 12 bits; n = the shortest special prefix
whose log2 sum reaches need; take the first d with log2(Q_top) + log2(P_n) ≤ 888. Top 22: digits {0-2}, {3-6},
{7-10}, {11-14}, {15-18}, {19-22}, 5 special primes. Every digit is live. The key's rows are Q pids 0..top then P pids
0..n-1; `digits` = 0..d-1, `n_digits` = d. Special(l), the primes a ciphertext at level l switches through, is the
shortest prefix reaching (the largest digit of any key top ≥ l, cut to pids ≤ l) + 12.

**Digit split per level** (`params.go` `digitSplit`): at level l, each digit keeps its primes ≤ l. A digit is merged
into the previous one while their log2 sum stays ≤ the largest full digit's log2 sum (+1e-9).

**NTT** (`internal/ckks/ntt.go`): negacyclic, Cooley-Tukey, bit-reversed output. psi is the 2N-th root
r = g^((q-1)/2N) for the smallest g ≥ 2 that is a non-residue mod q with r^N = -1 (`params.go` `primitiveRoot2N`). The
twiddle at index k is r^bitrev(k).

**Galois element** for a rotation r: 5^(r mod N/2) mod 2N (`params.go` `GaloisElement`). On an NTT-form row,
`out[k] = in[perm[k]]`, `perm[k] = bitrev(((2·bitrev(k)+1)·g mod 2N - 1) / 2)` (`params.go` `GaloisPerm`).

<a id="plan"></a>**The plan.** `GET /api/plan` holds everything the client needs for the current service: `preset`,
`layout` ("hb-digit-v1"), `in_level`, `in_scale`, `input`, `key_set`, `rot_levels` ({rotation step: top level}),
`relin_top`, `order`, `readout`, `cats`, `key_bytes`, `ct_bytes`, `windows_per_ct`, and `max_windows` (the
most windows one `/api/decisions` request may carry; 413 over it). Other fields may be present; a client ignores them.
Windows cover the state plaintext (bare text, see "The state plaintext" below), so `max_windows` windows hold
`max_windows` x 256 bytes of text, nothing added. Our client refuses a state over `max_windows` before encrypting it,
giving the text's bytes and exactly how many bytes of it one request holds (the longest prefix that fits); it never
splits a state. Where it sends several states in one request (the hook's prompt and its @-files, one state each;
concurrent `Decide` calls in one process), it splits them into requests within `max_windows` by the same count. A plan
without `max_windows` leaves the check to the server. Read it; never hard-code it. The client refuses a plan whose
`preset`, `layout` or `input` it does not write; `supported.json` lists the preset and layout pairs it speaks
(h16-g20-a31-l22 with hb-digit-v1), and `underseal check --plan [plan.json]` (no file: GET /api/plan) exits 1 naming
the mismatch. It then checks plaintext parity: a text state, encrypted on that plan with a throwaway key and opened
from the payload's wire bytes as the server reads them, must come back as exactly the text's UTF-8 bytes then zero
padding ([the state plaintext](#state-plaintext)). The release check (`tools/build.sh check`) runs it on the target's
plan. On h16-g20-a31-l22 with `layout` hb-digit-v1 the server key is 315414876 bytes (16 rotation keys plus
relinearization, `key_set` 6172ac69b937c997), `in_level` 22, `ct_bytes` 91264 a ciphertext and 2 ciphertexts a window
(`input.cts_per_window`). The key is built from the plan alone (`rot_levels`, `relin_top`, `order`); nothing in the
client names a key set.

## 5. Randomness

Stream format v1 (`internal/ckks/prng.go`):
- ChaCha20 (RFC 8439, 20 rounds), key = a 32-byte seed, nonce = three little-endian u32 words (domain, pid, sub),
  block counter = block index.
- Domains: 1 ciphertext `a`, 2 switching-key `a` (sub = digit), 3 secret, 4 error.

**Fresh seeds** (`prng.go` `FreshSeed`): a master of 32 random bytes, a counter starting at 0.
`fresh(label)` = increment the counter, then BLAKE2b-256(label ‖ counter as u64 LE, key = master, person =
"underseal.v1").

**Draws:**
- `ternary(n)` (`prng.go` `Ternary`): n u64 words of stream (fresh("secret"), domain 3, pid 0, sub 0); each word mod
  3, minus 1. A u64 is the word pair (lo, hi).
- `error(n)` (`prng.go` `Error`): n u64 words of stream (fresh("error"), domain 4, 0, 0); each is (number of CDT
  entries ≤ it) - 20.
- `uniform(seed, domain, sub, pid)` (`prng.go` `ExpandUniform`): block c gives 4 coefficients. Coefficient 4c+j is the
  128-bit little-endian value of words 4j..4j+3, reduced mod q.

## 6. The key pair

`Keygen` (`internal/ckks/keys.go`), from one 32-byte master:
1. s = ternary(N) on the master stream (counter 1).
2. The response secret s' : out master = BLAKE2b-256("out", key = master, person "underseal.v1") (`prng.go`
   `OutMaster`); s' = ternary(8192) on its own stream, placed at every 4th coefficient (N / 8192 = 4; `OutN` in
   `params.go`).
3. key_id = first 16 hex characters of SHA-256(fresh("key_id")) on the master stream (counter 2) (`prng.go` `KeyID`).

The secret key is the master. Keep it on the computer that made it; never upload it or send it anywhere. Our client
keeps it in the OS keychain.

## 7. The server key file

The server key is the evaluation keys the plan names, plus the response key (`internal/ckks/keys.go` `ServerKey`).

**Switching key** for a target secret sf cut to `top` (`keys.go` `switchingKey`):
- seed = fresh("key_a"). Rows = Q pids 0..top, then the first max(n_i) special primes.
- For each key digit i: if dead, burn one fresh seed (the unused error draw) and skip it. Else e = error(N) and, for
  each pid j in rows 0..top plus the first n_i special primes:
  `b_j = NTT(e) - a_j · s_j + g_j · sf_j (mod q_j)`, with a = uniform(seed, 2, i, j),
  g_j = (product of the first n_i special primes) mod q_j if j is in digit i, else 0.
- Each live digit is one array: its rows packed at their primes' bit widths.

**The key set** (`keys.go` `ServerKey`): rotation keys first, in ascending step order; sf = s with the step's Galois
permutation applied. Then the relinearization key, sf = s². The draws happen in this order. Each key's meta is
`{"step", "galois", "seed", "top", "rows", "digits", "n_digits"}`; relin has step "relin" and galois null.

**Write order** (`keys.go` `WireOrder`): the plan's `order`, kept to keys in the set; "relin" first if missing; then
any missing steps, ascending.

**Response key** (`keys.go` `OutKey`), on the out stream (counter after s'), over pids E = (q0, q1, p0): seed =
fresh("key_a"); for each j in (0, 1), for k < ceil(bits(q_j) / 16): e = error(N),
`b = NTT(e) - a · s' + s · (p0 · 2^(16k) mod q) on pid j only`, a = uniform(seed, 2, digit index, pid).

**Row packing** (`internal/ckks/wire.go` `PackRows`): each row of N values at w = bits(q) bits each, little-endian bit
order, each row starting on a byte boundary.

**File format: frames** (`wire.go` `FramesDump`): u32 LE header length, then the header (JSON written as Python's
`json.dumps` writes it: `", "` and `": "` separators, ASCII escapes), then the arrays back to back. Header:

```
{"v": 1, "meta": {"preset", "key_id", "keys": [...], "out": {"seed", "n_digits"}},
 "arrays": [{"dtype": "|u1", "shape": [bytes]}, ...]}
```

Arrays: every key's digits in write order, then the response key's digits. The server checks the exact layout and
size against the plan and refuses any other key ([section 16](#16-checks)).

## 8. Fingerprint and key picture

- The public identity is frames `{"preset", "out": {"seed", "n_digits"}}` with the response key's arrays
  (`internal/ckks/keys.go` `PublicID`). It is the same for every plan.
- Fingerprint: `us1:SHA256:` + base64 (no padding) of SHA-256 of that identity (`internal/keyimage/keyimage.go`).
- Key picture: OpenSSH's randomart of the 32-byte digest, titled "UNDERSEAL KEY" (`keyimage.go`). The console
  shows the same picture, so a person can match the computer and the browser.

## 9. Make a key pair without our client

[`tools/keypair.py`](tools/keypair.py) makes the key pair in plain Python 3.8 or later, standard library only:

```
python3 keypair.py plan.json
```

`plan.json` is the `GET /api/plan` answer. It writes:
- `underseal-secret.key`: the base64 master, mode 0600. It stays on this computer; never upload or share it.
- `underseal-server-key.bin`: the server key to upload.

It prints the size and the fingerprint. It follows sections 5 to 8, so from the same master its server key is the same
bytes as our client's.

Then start sign-in ([section 3](#3-sign-in-device-flow)) with that key and upload `underseal-server-key.bin` on the
Keys page with the code.

Before uploading, check the file with [`tools/check.py`](tools/check.py) (`python3 check.py underseal-server-key.bin
plan.json`, [section 16](#16-checks)): it runs the server's key checks.

## 10. The sealed question

The question block travels sealed, never in the clear (`internal/pqc/pqc.go`):
- HPKE (RFC 9180) base mode. KEM MLKEM1024-P384 (0x0051), KDF HKDF-SHA384, AEAD AES-256-GCM, info
  `"underseal/v1 question"`.
- The question key comes from `GET /api/question_key` (field `key`, base64, 1665 bytes = ML-KEM-1024 key ‖ P-384
  point). Pin its SHA-256 and refuse a change.
- Sealed = enc ‖ ciphertext; overhead 1681 bytes. The server refuses a sealed question under 1682 bytes or one that
  does not open to the object below (`req_question`, [section 16](#16-checks)).
- Plaintext: the question block, canonical JSON (keys sorted bytewise, UTF-8, no whitespace, no HTML escaping;
  `client/decide.go` `CanonicalJSON`, `questionBlock`; `vectors/pqc.json` holds one sealed example):

```
{"model"?: string, "questions": {name: {"type": "choice"|"score"|"noul", "instructions": string, "criteria"?: ...}}}
```

- `model`: absent or `"ellie"` (the latest version), or `"ellie-<version>"` (a version pin); else 400 `req_model`.
- `questions`: 1 to 16 (`max_questions`) named questions; a name is 1 to 64 characters of `A-Z a-z 0-9 _ -`.
- `choice`: `criteria` is an object option -> description (`""` allowed), 2 to 255 (`max_options`) options. The
  options' order is the keys sorted bytewise; the text of each option is the key, or `key: description`.
- `score`: `criteria` is an array of 2 to 10 levels, lowest first (order kept); the text is the level.
- `noul`: `criteria` absent or null, or `{"true": text, "false": text}` (exactly those two keys, each non-blank: what a
  yes and a no mean; the model reads these two texts in place of `yes`, `no`); the options are `yes`, `no`.
- `instructions`: not empty.

The client runs the same checks before sending (`client/decide.go` `checkQuestions`) and names the check and the
question when one fails.

## 11. The request

`POST /api/decisions`, `Content-Type: application/underseal-sealed`, `X-Underseal-Req: <32 hex, new per request>`
(`client/verify.go`), with a Content-Length (no chunked body).

**The sealed body** (`internal/pqc/body.go`). The body below is sent sealed whole to the server's question key, so
anything that relays it sees only ciphertext: HPKE base mode, MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM, info
`"underseal/v1 body"`, enc (1665 bytes) then frames `[u32 LE len(ct) | last-chunk bit][ct]` of 64 KiB chunks
(RFC 9180 multi-message; the last-chunk bit is also the chunk's one-byte AAD). The 200 answer comes back sealed the
same way under RFC 9458 response keys (a fresh 32-byte nonce, then frames); the client refuses an unsealed 200. Errors
stay plain JSON. Only `Authorization`, `X-Underseal-Req` and `Content-Length` are outside the seal. Overhead: +3,265
bytes on a 5 MiB body. `last-request.bin` keeps the inner body, `last-request.sealed` the bytes as sent.

Inner body (`client/verify.go`):

```
[u32 LE length][sealed question][u32 LE length][frames header][ciphertexts]
```

<a id="state-plaintext"></a>**The state plaintext** (encrypted; `client/render.go` `RenderState`, the one rendering):
the client never rewrites your data. A string state, or an object of exactly one field holding a string
(`{"text": "..."}`, the usual case, and every state the plugin's hook and `verify` send): exactly that string's UTF-8
bytes. Anything else: the state value's own bytes exactly as you sent them (no re-encoding, no canonical form, no key
sorting, no whitespace change), so nested JSON goes as is, and CSV, headers or any text go as a JSON string state (its
exact bytes). `vectors/state-render.json` pins the rule (odd whitespace, key order, duplicate keys and number forms
survive byte for byte). These bytes are what the windows hold.

**Windows** (`internal/ckks` `TraceWindows`): the state plaintext's bytes, cut into 256-byte windows,
k = max(1, ceil(bytes / 256)), the last zero-padded. Several states may share a request (the same question block):
each gets its own windows, back to back, and meta `"scans"` lists each one's count (2 to 64 states). The plan's
`input` must equal the client's layout filled for the plan's preset (trace_k, period) exactly (`client/client.go`
`InputLayouts`).

**Placement on hb-digit-v1**: each window as two ciphertexts, A then B (window m -> ciphertexts 2m and 2m + 1). Each
half byte of the window is written as two base-4 digits, one into A and one into B, at a fixed slot of a 512-slot
period that repeats 2^trace_k times (trace_k = log2(slots / 512) = 6 at 2^16). The exact digit values and slot
formula are the reference code: `DigitPlace` and `DigitSlot` in `internal/ckks` (and `DigitUnplace`, its inverse). The
wire's `k` and `scans` count ciphertexts (2 a window); no `subset_k`.

**Encoding** (`internal/ckks/encode.go` `EncodeCoeffs`): slot j at index (5^j mod 2N - 1) / 2, its conjugate at
(2N - 5^j mod 2N - 1) / 2; b = FFT / N; coefficient i = round-half-even(Re(b_i · conj(ζ^i)) · in_scale), ζ = e^(iπ/N).

**Encryption** (`internal/ckks/subset.go` `encryptInput`), fresh randomness per request: seed = fresh("ct_a"),
e = error(N), a = uniform(seed, 1, 0, pid), `c0 = NTT(m + e) - a · s` over pids 0..in_level. Only the seed and a subset
of c0 are sent (`subset.go` `EncryptInput`): per row, INTT(c0) and keep coefficients j = 0 mod 2^trace_k (N / 64 =
1024 a row at 2^16); the server rebuilds the rest from the seed and the periodic slots.

**Header** (`subset.go` `EncryptInputTo`): frames meta `{"k", "layout": "hb-digit-v1", ["scans"], "cts": [{"seed",
"level", "scale"}]}`, k = 2 x windows, one `|u1` array per ciphertext of exactly `ct_bytes`, level = `in_level`,
scale = `in_scale`. The server checks the body in the order of [section 16](#16-checks).

## 12. The response and decryption

**Response** (`client/decide.go` `readDecisions`): one frames message, meta

```
{"model": "ellie-<version>", the version that answered (or "ellie"),
 "order": [question names, sorted bytewise],
 "answers": {name: {"type", "options": [...] (choice, noul) | "levels": [...] (score)}},
 "usage": {"tokens", "state_tokens", "question_tokens", "cost"}}
```

and one `|u1` array a question, in `order`. Each array is one answer (`internal/ckks/open.go` `ParseResponse`): frames
meta (`scale`, `version`, `readout`, and the answer-format fields of "Reading the scores" below) and two arrays
c0 [n0, 3] and c1 [n1, 3] of `<u2` (each value 48 bits, three u16 words, low first; n1 = 8192). A request with several
states gets, in each answer's array, frames `{"scans": n}` with one `|u1` array per state, in order (`open.go`
`SplitScans`). The answer's version, format and categories come from its own frames meta. A failure after the request
is accepted fails the whole call (an error, no partial 200).

**Decryption** (`open.go` `OutOpenCoeffs`, `OutOpen`): m_t = (c1 · s' read at coefficient t · (n1 / n0) of the
dimension-n1 negacyclic product + c0_t) mod 2^48, centered. Place m_t at coefficient t · N / n0, decode with the
response scale (`encode.go` `DecodeCoeffs`), and keep the real parts of the first M slots.

**Range check** (`open.go` `OutCheck`; the client fails closed). Before reading any score, every decoded slot (all
N/2, not only the first M: the scores repeat over every slot) must be finite, with |real part| < L and |imaginary
part| ≤ L / 16, where L = 2^47 / scale is the response's own bound (the largest value a coefficient mod 2^48 can hold
at the response scale); the scale itself must be positive and finite. L comes from the answer's public `scale`, never
from a constant. Scores are real, so a correct answer's imaginary parts are noise. An answer that fails is that
answer's `{"error"}` (the others are read) and the call returns an error: our client treats it as a check that could
not run (section 13a and the client's DESIGN.md "Prompt hook"), never shows its values, and never caches it.

**Reading the scores** (`open.go`, `client/decide.go` `optionAnswer`, `categoryAnswer`). Round every score to 2
decimals first (`client.Round2`): the low bits of a raw decryption carry noise that can leak the secret key. The server
answers one score an option (unnormalized, not probabilities); the client turns them into the answer's fields:

- `choice`: `probabilities` = softmax of the rounded scores, each rounded to 4 decimals; `choice` = the top option;
  `confidence` = its probability.
- `score`: `probabilities` per level as above; `score` = sum of p_i · i over levels i = 1..n (1-based), 2 decimals;
  `legend` = {"1": first level, ...}.
- `noul`: `noul` = P(yes), the softmax of (yes, no), 4 decimals.
- `read` (on an `"option"` readout): `{"has": [option indices], "th": number or null, "rowrel": bool}`, indices into
  the question's options in the order sent. On a `choice` question `choice` = the top option among `has` on the
  2-decimal scores; when `th` is set and that score is under it, the first option not in `has`; `confidence` = that
  option's probability. `rowrel` adds `relative`: each option's score less the top score, 2 decimals, for the caller's
  label threshold. `probabilities` are unchanged; other question types ignore `read`; an index past the options is
  that answer's `{"error"}`. Without `read`, the answer is as above.
- `readout` is one of `"option"` (also when absent; the bullets above), `"tokenpool"` or `"linear"` (the client's list
  is `Readouts` in `internal/ckks/open.go`). Any other readout, or a `decode` the client does not know, is that
  answer's error in plain words ("the server answered in a format this version of the Underseal client cannot read
  ..., so nothing was decided"): never a guess.
- An answer with categories (`readout` `"tokenpool"` or `"linear"`, read the same way): one score s_c per category, M = len(cats);
  `cats` is required. Flags: `decode` absent or `"cuts"`: category c is flagged when s_c ≥ 0. `decode` `"top1"` (with
  `theta`, one value a category, and `margin`): r = s + theta; j = the argmax of r (ties: the first); only j is
  flagged, and only when s_j ≥ 0; when `margin` > 0 the runner-up of r is flagged too if r_j − r_runner-up ≤ margin.
  Each category's `P` = sigmoid(rounded s).
  - Without `omap`: `noul` = sigmoid of the top score, kept on the flags' side of 0.5 (≥ 0.5 exactly when one is
    flagged); `choice` = softmax over the categories; a `score` question is that answer's `{"error"}`.
  - With `omap`: one entry an option, in the question's option order (noul: yes, no), each the categories that choose
    it. The options chosen: an option with categories when any of them is flagged; the `[]` option when none of the
    categories any option holds is flagged. Each option's score is the top score of its categories (the `[]` option:
    minus the top score over every held category) and its P the sigmoid of that, kept on its chosen side of 0.5.
    `noul` = P(yes); `choice` = the chosen option with the highest P, `probabilities` = softmax of the option scores.
    An `omap` whose length is not the question's option count is that answer's `{"error"}`.

The decision is `{"model", "answers": {name: {...}}, "usage": {"tokens", "cost"}}` (`cost` only when the server sent
one, section 13); an answer that fails is `{"error": "..."}`.

## 13. Billing

Each state window costs 62 tokens, once, plus each question's ceil(bytes / 4), its bytes being the UTF-8 bytes of its
instructions and of each option text (section 10). Output is free. The answer carries `X-Underseal-Tokens` with the
request's total and meta `usage` the same split (`state_tokens`, `question_tokens`); our client splits a grouped
request's total over its states by windows. The answer also carries the request's debit, `X-Underseal-Cost` and meta
`usage.cost`: exact dollars as a decimal string ("0.000341", at least 2 decimals, at most 6), the amount charged,
ceil(tokens x price) µ$. The client shows it as written (`cost $0.000341`; a grouped request's split over its states by
windows in whole µ$, summing to it) and shows no cost when the server sent none or sent anything but such a string; it
never computes one itself. The request id de-duplicates: a retry with the same `X-Underseal-Req` is never billed
twice. When an attempt whose body went through gets no answer back (a timeout, a 5xx or a dropped connection: the
server may have answered and charged it), it is not sent again ([section 14](#14-errors-and-retries)). When a retried
attempt is refused 402 or 409, the client names the request id and says the first attempt may have been charged,
instead of only the server's refusal.

## 13a. Organization setting: allow send anyway

Owners and admins set "Allow sending unchecked prompts" on the console's Settings page
(default off). A client that blocks prompts it could not check may let the person send such a prompt anyway only
while this is on. The setting reaches the client on answers that name the organization, so it is known when the
service is down:

- `POST /api/keys/{id}/ready` 200: `"allowSendAnyway": true|false` in the JSON.
- `POST /api/decisions`: header `X-Underseal-Allow-Send: 1` (on) or `0` (off) on every answer for an accepted key
  (200, and refusals such as 402 that name the organization). Absent: the server does not say; keep the cached value.

Our client caches the last value with its time and API URL (`state.json` `org`) and treats it as off when unknown,
from another API URL, older than 7 days or dated in the future; it drops it on reset and on any 401
(`client/client.go` `OrgSeen`, `orgAllows`). A prompt the check blocked for sensitive data is never sendable by
this setting.

## 14. Errors and retries

Errors are JSON `{"error": "...", "check"?, "question"?}`, sometimes with `"ref"`. A refusal by one of the
[checks](#16-checks) reads `"<code>: <message> (<detail>)"` and also carries `"check": "<code>"`, and
`"question": "<name>"` when one question failed it.

| Status | Meaning |
|---|---|
| 400 | A request or server key that fails a [check](#16-checks) (`"check"` names it, `"question"` the question); not billed |
| 401 | Missing or invalid credential |
| 402 | Out of credits |
| 403 | `"check": "safety"`: the whole request is refused for safety, naming `"question"`; nothing is scored, the request is billed, and `X-Underseal-Allow-Send` never overrides it (our client blocks, never "send anyway"). It may carry `"review": {"question", "rule", "token"}` for the first refused question: the user can ask for a review ([section 14a](#14a-review-of-a-refused-question)). Device flow: `access_denied`. (A TLS hello without a post-quantum hybrid group the server takes gets no HTTP answer: the handshake fails, [section 1](#1-transport).) |
| 408 | The body arrived slower than 1 MB/s plus 10 s |
| 409 | The request id was already used; or `/ready` before the upload matched; or `"check": "key_missing"`: the server no longer has this key's server key file (see below) |
| 410 | The sign-in code expired or was used |
| 411 | No Content-Length |
| 413 | Too many windows in one request: "This request is too long: N windows; the limit is M windows (about K KB) per request. Split the text into smaller requests." (or "split into smaller requests (...)") |
| 429 | Rate limited: wait `Retry-After` |
| 503 | Try again (`Retry-After`) with the same request id; a 5xx after the debit is credited back, so the retry is charged once. `"check": "server_busy"` ("server busy, try again shortly. Not charged; safe to resend"): a temporary failure on our side. `"check": "safety_unavailable"` ("safety check unavailable, try again shortly"): the safety check gave no verdict, so the request is refused (fail closed) but not billed and carries no `"review"`. `"server key unavailable"`: the server could not read the key just now. Feedback: `"feedback is not open on this server"` ([section 14b](#14b-feedback-on-a-wrong-answer)) |

Our client retries GETs (never charged) up to 5 more times on a refused connection, 429, 502, 503, 504 or a dropped
connection, waiting `Retry-After` (at most 30 s) or 1, 2, 4, 8, 16 s (`client/client.go` `retry`), so a server
restart is waited out. A 502, 503 or 504 it gives up on reads "the server is restarting or busy (HTTP 503)", never
the gateway's own page; in setup, sign-in, joining and the key upload it reads "The server is restarting or busy. Run
setup again in a minute." `/api/decisions` gets up to 2 more attempts (1 s, 2 s) only while its body has not all gone
through (a refused connection, or a busy answer or drop before the upload ended), and after a 429 (a refusal: nothing
ran). Once the whole body is through, it is never sent again: the server may be working on it. Each attempt is allowed
at least 100 s (5 min plus the body at 256 KB/s). If that attempt then gets no usable answer (a timeout, a dropped
connection, a 5xx), the client says so, names the request id and says it may have been charged.

**Missing server key (409 `key_missing`).** `/api/decisions` answers
`409 {"error": "key_missing: ...", "check": "key_missing", "ref"}`
when the key is active but the server no longer has its server key file. Nothing was computed; the request id is
debited once and a re-send with the same id is not billed again. Our client handles it without asking: it derives the
server key again from the device key (the same bytes as at setup, [section 7](#7-the-server-key-file)), calls
`POST /api/keys/{id}/upload`, PUTs the file to the `uploadUrl`, calls `POST /api/keys/{id}/ready` and re-sends the same
request (`client/client.go` `reuploadKey`, `KeySettle`; `client/decide.go`). Right after the upload, the re-send may
get `key_missing` again: the client re-sends after 3 s and again after 5 s more (8 s in all), never uploading a second
time. Still `key_missing` after that is an error ("the server lost this computer's server key again right after it was
uploaded again"), never a loop. The device key never leaves the computer; there is no new key id and no browser
approval. `key_present` from `/upload` means the server has the file again: just re-send. Time added: one server key
upload (the plan's `key_bytes`) at the computer's upload speed, plus a few seconds for `/ready`.

## 14a. Review of a refused question

A safety 403 with `"review"` lets the user ask a person at Underseal to look at the refused question. Our client asks
first ("Send this question to Underseal for review?") and sends only on an explicit yes; the state (the text) is
never sent, only the question.

`POST /api/reviews`, `Content-Type: application/underseal-sealed`, Bearer, the body sealed to the question key exactly
as a `/api/decisions` body ([section 11](#11-the-request)):

```json
{"token": "<review.token>", "question": {"name", "type", "instructions", "criteria"?}, "note": "<optional, at most 2000 bytes>"}
```

`question` is the refused question exactly as it was sent (the server checks it against the token). The answer is
plain JSON `202 {"id": "<hex>", "status": "pending"}`; it is never retried. `GET /api/reviews/{id}` answers
`{"id", "status", "reason"?}` (`pending`, then the outcome). Our client: CLI `underseal review status <id>`, MCP
`status` with `review_id` (`client/review.go`).

## 14b. Feedback on a wrong answer

The user can tell Underseal an answer was wrong. Only the question, Underseal's answer, the correct answer and an
optional note are sent; never the state (the text), a ciphertext or a file. Feedback reaches Underseal in a form the
team can read, so it is an explicit opt-in: our client shows exactly what will be sent, says so ("Sending feedback
sends this question and your note in a form the Underseal team can read."), and sends only on an explicit yes, with
`"consent": true`.

`POST /api/feedback`, `Content-Type: application/json`, Bearer, exactly these fields:

```json
{"question_sealed": "<base64>", "answer": "<option>", "correct": "<option>", "note": "<optional, at most 500 characters>", "consent": true}
```

`question_sealed` is standard base64 of `Seal(question, question key)` ([section 10](#10-the-sealed-question)), where
`question` is the JSON `{"name"?, "type", "instructions", "criteria"?}` exactly as asked (our client writes it as
canonical JSON). `answer` and `correct` are each one of the question's options: a `choice` key, a `score` level, or
`yes` / `no`. A plain `question` field or any other field is refused. Without `"consent": true` (missing or false) the answer is
`428 {"check": "req_feedback_consent", "error"}` ("Are you sure? Sending feedback sends this question and your note in
a form the Underseal team can read. To send it, repeat the request with "consent": true."): nothing is opened or
stored and it does not count toward the daily limit; repeat it with consent only after the user agrees. Answers:
`201 {"id"}`; `400 {"check":
"req_feedback_key", "error"}` when the seal does not open (the question key changed: fetch it again, seal again and
send once more; the only answer our client retries); `400 {"check": "req_feedback", "error"}` for any other refusal
(final: our client shows the server's message); `413 {"check": "req_feedback", "error": "req_feedback: the item is over
the request limits"}` for a body over the server's size limit; `429` past 100 a day per organization; `503 {"error":
"feedback is not open on this server"}` when feedback is off on that server. Feedback is free. `GET /api/feedback`
lists the organization's feedback (`{"feedback": [{"id", "at", "question_sha256", "answer", "correct", "note"?}]}`,
newest first; `question_sha256` is the sha256 of the question JSON) and `DELETE /api/feedback/{id}` deletes one. Our
client: CLI `underseal feedback`, MCP `feedback` (`client/feedback.go`).

## 15. Test vectors

`vectors/` holds byte-exact vectors, each set with a `manifest.json` (dtype, shape, SHA-256):

- `h16-g20-a31-l22/`: the preset's parameters (primes, roots, per-key gadget), a secret key and its embedded response
  secret from a fixed master, and a payload text.
- `digit-h16-g20-a31-l22/`: hb-digit-v1: `GET /api/plan`'s wire fields for the preset and a grouped payload (slots,
  encoded integers and payload bytes, by SHA-256).
- Files too large to commit are listed by SHA-256 only; the tests that need their bytes skip without them
  (`go test ./...` passes on the repository alone).
- `checks/`: the check list and its golden cases ([section 16](#16-checks)).
- `pqc.json`: an HPKE seed, public key and a sealed question block (canonical JSON).
- `state-render.json`: the state plaintext rule ([section 11](#state-plaintext)).

Response decryption is tested on values the tests encrypt themselves under the test key.
`internal/ckks/vectors_test.go` checks this client against the vectors.

## 16. Checks

The server runs one list of format checks on every server key and every `POST /api/decisions` body, in this order. A file
that fails one is refused (400, or 409 for `key_upload`) with `"<code>: <message> (<detail>)"` and `"check": "<code>"`.
The codes are stable. The list, with golden cases (our files pass; each mutated file fails with its code), is
[`vectors/checks/checks.json`](vectors/checks/checks.json). This client
(`internal/ckks/check.go`), `tools/check.py` and the server all pass the same cases (`internal/ckks/check_test.go`).
The request cases are one hb-digit-v1 window (2 ciphertexts, no `subset_k`) at the served preset; without a plan the
checks take the layout to be hb-digit-v1.

| Code | File | Check (the message) |
|---|---|---|
| `key_size` | server key | the server key is not the plan's size (GET /api/plan key_bytes); also checked at device start and key upload |
| `key_header` | server key | the server key does not start with the plan's u32 LE header length and a JSON frames header {v, meta, arrays} |
| `key_version` | server key | the frames version is not 1 |
| `key_preset` | server key | the key's preset is not the plan's |
| `key_id` | server key | key_id is not 16 lowercase hex characters |
| `key_steps` | server key | the keys are not the plan's (rot_levels steps and relin, in the plan's order) |
| `key_layout` | server key | a key's galois, top, rows, digits or n_digits, or the response key's n_digits, is not the plan's |
| `key_seed` | server key | a seed is not 64 lowercase hex characters |
| `key_arrays` | server key | the arrays are not one \|u1 array per digit of its rows' packed size (prime bit widths x N / 8) |
| `key_spelling` | server key | the header is not spelled as Python's json.dumps writes it (', ' and ': ' separators, field order, ASCII escapes) |
| `key_residue` | server key | a packed value is not below its prime |
| `key_set` | device start | the key set is not the plan's (GET /api/plan key_set); checked at device start and key upload |
| `key_upload` | key ready | the uploaded key does not match its declared size and CRC32C; upload again (POST /api/keys/{id}/ready, 409) |
| `req_shape` | request | the body is not [u32 LE length][sealed question][u32 LE length][frames header][ciphertexts] |
| `req_question` | request | the sealed question is not 1682 bytes to 1 MiB, or does not open to {model?, questions} |
| `req_questions` | request | questions is not 1 to max_questions named questions, or their tokens total over max_schema_question_tokens |
| `req_qname` | request | a question name is not 1 to 64 characters of A-Z a-z 0-9 _ - |
| `req_qtype` | request | a question type is not choice, score or noul |
| `req_criteria` | request | criteria is not 2 to max_options options (choice), 2 to 10 levels (score), or absent or {true, false} texts (noul), or instructions is empty |
| `req_model` | request | model is not ellie or ellie-<version> |
| `req_header` | request | the frames header is not one JSON object {v, meta: {k, layout, scans, subset_k, cts}, arrays} with no other fields |
| `req_version` | request | the frames version is not 1 |
| `req_layout` | request | the layout is not the plan's (GET /api/plan layout) |
| `req_windows` | request | k is not a ciphertext count of 1 or more (even on hb-digit-v1: 2 ciphertexts a window) |
| `req_subset` | request | subset_k is given on a layout that takes none (hb-digit-v1 takes none) |
| `req_scans` | request | scans is not 2 to 64 ciphertext counts of 1 or more (even on hb-digit-v1) summing to k |
| `req_cts` | request | the ciphertexts are not ceil(k / windows_per_ct), one array each |
| `req_level` | request | a ciphertext's level is not the plan's in_level |
| `req_scale` | request | a ciphertext's scale is not the plan's in_scale |
| `req_seed` | request | a ciphertext's seed is not 64 lowercase hex characters |
| `req_array` | request | a ciphertext array is not \|u1 of the plan's ct_bytes |
| `req_length` | request | the body length is not its header's size plus its ciphertexts (Content-Length) |
| `req_residue` | request | a ciphertext value is not below its prime |

The transport check ([section 1](#1-transport): TLS 1.3 with a post-quantum hybrid key exchange, else the handshake
fails or the API answers `403` `tls_group`) comes before all of these.

**Run the checks yourself.** Two checkers, one list:

```
python3 check.py server-key.bin plan.json     # a server key file against GET /api/plan
python3 check.py request.bin [plan.json]       # a POST /api/decisions body; without plan.json, only the plan-free checks
python3 check.py --list                        # the list as JSON
python3 check.py --tls [port]                  # your client's TLS hello: point it once at https://localhost:9443/
underseal check <file> [plan.json]             # the Go client; without plan.json it fetches GET /api/plan
underseal check --tls                          # this client's TLS hello, and the group the API negotiated
```

[`tools/check.py`](tools/check.py) is Python 3.8 or later, standard library only. Exit 0 prints `ok: ...`; exit 1
prints the first failed check as the server would; exit 2 is a usage error, or a plan whose `key_bytes`, `ct_bytes`
or `windows_per_ct` this checker does not compute (get a newer checker). `--tls` exits 0 only if the hello offers
SecP384r1MLKEM1024 or X25519MLKEM768 over TLS 1.3. The checkers do not see the server's key set (`key_set`) or the
upload (`key_upload`): those need the server.
