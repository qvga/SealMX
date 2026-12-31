# 0004 · Configurable auto-lock and emptying Trash

The owner approved this design on 2026-12-31.

Emptying Trash takes one click and one security-key verification for the whole folder. A click without verification was rejected because a stolen session or an unlocked device could then erase mail. The browser supplies the archive names because the server cannot read the Trash flags. The one-use challenge binds those names and the snapshot revision, so a message restored on another device is never removed by a stale list. Files are removed individually. The response names any that remain.

The mailbox locks after 5, 10, 15 or 20 minutes without activity. The default is 15 minutes. Every session ends 20 minutes after unlock, even while in use. The first version allowed up to 8 idle hours and 12 hours in total. The owner rejected that on the same day because a stolen session could be kept open for 12 hours. A browser-only setting was rejected because the server session would still expire. The server stores the policy in lock.json, and changing it requires a fresh assertion. Each session keeps the policy that was in force at unlock.

Only an explicit activity request renews a session. Background decryption and refreshes do not. The server allows one extra minute so that the browser can limit activity requests to one every 30 seconds.

Settings use one wider dialog with sections. All sections stay in the document while it is open, so switching does not discard edits.
