---
description: Set up Underseal on this computer (or sign it in again)
---

Call the `setup` tool with no arguments. If it asks for confirmation, show the user the screen exactly as returned (the key image in a code block) and ask: "Allow Underseal to create this key?" Call `setup` with the `confirm_token` only after the user says yes in their own message (typing /underseal:allow is a yes); if they decline, call it with `cancel: true`. Then show the user the result as returned, including the browser approval link, and tell them to approve this computer there.
