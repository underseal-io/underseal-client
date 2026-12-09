---
description: Show exactly what Underseal sent over the wire, and check that your text is not in it
argument-hint: "[optional text to search for]"
---

Call the `verify` tool (pass `$ARGUMENTS` as `search` if it is not empty) and show its output to the user exactly as returned, inside a code block. Add nothing else unless the output says "plaintext found: YES", in which case say plainly that their text was found in the request and that they should stop using Underseal and report it.
