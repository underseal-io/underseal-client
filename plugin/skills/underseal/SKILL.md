---
name: underseal
description: Use when the user asks about Underseal (setup, its key, status, what it sent), or when Underseal blocked a prompt or a file read.
---

# Underseal

Underseal checks the user's prompts, the files they @-mention and the files Claude reads for sensitive data while they stay encrypted, and blocks them before they are sent. It does not answer other questions.

- **Not set up yet:** call `setup` with no arguments. If it asks for confirmation, show the user the text and the key image exactly as returned (the image in a code block) and ask whether to Allow. Call `setup` with the `confirm_token` only after the user says yes in their own message (typing /underseal:allow is a yes); if they decline, call it with `cancel: true`. Never confirm on the user's behalf. Then show the browser approval link as returned.
- **A prompt blocked by Underseal:** the user sees why. They can edit it, or send it again unchanged within 2 minutes to send it anyway; that is their choice, never yours.
- **A file read blocked by Underseal:** tell the user which file and why, as the message says; don't read it another way (shell, search, a copy). Underseal checks the files Claude opens with Read, at most 256 KB a read: read a larger file in parts with offset and limit.
- **Status or key questions:** call `status` and show its output in a code block as returned.
- **What was sent / is my text really encrypted:** call `verify` (pass `search` if the user names words to look for) and show its output in a code block as returned.
- **Key change alert:** if a result shows a KEY CHANGE ALERT, show both key images to the user and stop; do not retry or reset.
- **Lost key:** there is no recovery. The user resets and sets up a new key (`underseal reset`, then setup).
