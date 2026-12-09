# Changelog

## 1.0.0 (2026-12-09)

First public release. Licensed under the MIT License.

- One static binary for macOS (arm64, amd64), Linux (amd64, arm64) and Windows (amd64), with nothing else to install.
  It encrypts on this computer, sends only ciphertexts and sealed questions to the Underseal API, and decrypts the
  answers here. No model, vocabulary or tokenizer is on the client.
- Claude Code plugin: checks each prompt, the files it @-mentions and the files Claude reads, and blocks sensitive
  data before it is sent. A blocked prompt sent again unchanged within 2 minutes goes through (only a hash of it is
  kept). Until setup is done, prompts go through with one notice a session. Install in one command:
  `claude plugin install underseal --marketplace underseal-io/underseal-client`.
- OpenAI Codex (CLI and app) and xAI Grok Build (2.0.15 or later): the same plugin, prompt hook, block text and
  send-anyway rule. In Grok, files read with `read_file` are checked too.
- Claude Desktop extension (`.mcpb`): the same tools, with an advisory file check you ask for.
- MCP tools under the server `underseal`: `setup`, `check`, `check_file`, `status`, `verify` and `feedback` (the
  Claude Code plugin exposes `setup`, `status` and `verify`).
- Command line: `setup`, `status`, `decide`, `verify`, `check`, `feedback`, `reset`, `version`, `mcp`. `version`
  names the build's commit: "underseal 1.0.0 (<commit>)". `status` exits 1 when this computer cannot send a request.
  `--timing` prints each phase on stderr.
- Keys: the secret key is made on this computer and never leaves it. It is kept in the OS keychain (macOS Keychain,
  Windows Credential Manager, Linux Secret Service), or on Linux without one in a key file only you can read (mode
  0600 in a 0700 folder under `~/.config/underseal/keys`), bound to this computer. `setup` shows the server key
  upload's size and progress, and can be run again after it stops part way.
- Transport: TLS 1.3 with a post-quantum hybrid key exchange only (X25519MLKEM768, or SecP384r1MLKEM1024 when a
  server refuses it), never a classical one. The question and the request body are also sealed end to end (HPKE,
  MLKEM1024-P384 / HKDF-SHA384 / AES-256-GCM).
- `underseal verify` shows the last request byte for byte, so you can see that only ciphertexts went out.
- `underseal check --plan [plan.json]` says whether this client can use a server's plan; `supported.json` lists the
  preset and layout it speaks.
- Text over the server's per-request window limit is refused on this computer before it is encrypted or sent; no
  text is ever split. Empty text is refused before anything is sent.
- A decision whose request went through is never sent again; when an answer is lost, the error names the request and
  says it may have been charged. Busy or restarting servers get a plain message.
- Feedback on a wrong answer sends only the question, Underseal's answer, the correct answer and an optional note,
  after showing exactly what will be sent and asking first. Your text is never sent.
- Managed roll out for organizations (Jamf, Kandji, Intune or any script runner).
- Feedback consent: `feedback` says the feedback reaches Underseal in a form the team can read, and sends
  `"consent": true` only after you say yes.
- `noul` (yes/no) questions may carry criteria `{"true": what a yes means, "false": what a no means}` (both non-blank);
  the model reads those two texts for yes and no. Without criteria a noul is unchanged.
