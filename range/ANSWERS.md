# Answer key

Seventeen bugs are planted in `vulnerable/`. Try to find them yourself before reading on;
`fixed/` holds the same bootloader without them.

`eval/score.py --range` reads the table below, so the line numbers are checked.

| Where | Rule | What is wrong | How `fixed/` deals with it |
|---|---|---|---|
| vulnerable/main.c:18 | unverified-image | The factory RAM boot command runs whatever it is sent. | The command is gone. |
| vulnerable/update.c:27 | nonce-reuse | Every release is encrypted under an all-zero counter block with the same key. | The packer picks a random nonce per release and signs it with the header. |
| vulnerable/update.c:38 | length-overflow | Two 32-bit lengths are added before being compared with the maximum, and the sum can wrap. | Each length is compared with its own buffer. |
| vulnerable/update.c:41 | tainted-length | The release notes go into 64 bytes on the stack, but the only limit on their length is the size of the image buffer. | `notes_len` is compared with `sizeof(notes)`. |
| vulnerable/update.c:53 | rollback | Version 0 skips the version comparison and is a value anyone holding an old development build has a signature for. | `check_version` has no exceptions. |
| vulnerable/card.c:30 | verify-toctou | The card is read once to check the signature and a second time to program the flash. | One read into RAM; that copy is checked and used. |
| vulnerable/recovery.c:24 | verify-ignored | The signature result is logged and nothing else happens with it. | `verify_digest` is tested before the write. |
| vulnerable/plugin.c:25 | verify-after-use | Chunks go straight into the live slot, and the signature is checked after the last one. | Chunks go to staging; the slot is written after the check. |
| vulnerable/config.c:16 | unauth-crypto | Flight limits are encrypted with CTR and have no MAC, so they can be altered in transit. | HMAC over nonce and ciphertext, checked before decrypting. |
| vulnerable/telemetry.c:27 | nonce-reuse | The report counter lives in RAM and starts again at every power-on. | The counter is kept in flash and advanced before use. |
| vulnerable/debug.c:9 | hardcoded-key | The unlock key is the same constant in every unit. | Read from the per-unit keystore. |
| vulnerable/debug.c:20 | weak-rng | The unlock challenge comes from `rand()`, which nobody seeds. | `trng_read`. |
| vulnerable/debug.c:29 | timing-compare | `memcmp` on the expected MAC. | `_compare` from TinyCrypt, which reads every byte. |
| vulnerable/debug.c:38 | secret-not-wiped | The session key is cleared by a `memset` nothing reads afterwards, so the compiler may drop it. | `secure_wipe`, which writes through a volatile pointer. |
| vulnerable/debug.c:45 | secret-logged | The session key is printed on the debug port. | Not printed. |
| vulnerable/debug.c:47 | weak-kdf | The session key is one SHA-256 of a four-digit PIN. | PBKDF2 with a per-unit salt. Four digits is still a small space; see the note in the README. |
| vulnerable/debug.c:63 | signed-length | A signed count is compared only with its upper limit. | Unsigned count. |
