# Labelled test cases for embedded security mistakes

14 C modules, each written like a file from a different firmware project, plus a shared `fw.h` with typedefs and
prototypes. They measure how well a static analyser finds 19 kinds of mistake. The files are never linked or run;
each passes `gcc -fsyntax-only`.

- 57 `bad_*` functions, 3 for each of 19 rules. Each is meant to have exactly one bug.
- 46 `ok_*` functions that do a similar job correctly. A report in one of them is a false alarm.
- Other functions are helpers and carry no label.

Labels: `// expect: RULE` ends the line a reviewer would point at. Score by function; the line is a guide.
One label is at file scope: `s_join_key` in `lora_wl.c` belongs to `bad_wl_join_request`, which uses the key.
`python3 check.py` checks the counts and that every label is where it should be.

## Who labelled it

Written and labelled by a language model that had not seen the analyser; not reviewed by a person.
Nothing here was run through an analyser before the files were frozen. API names and argument orders were written from
memory and not compared with the vendor headers.

## Arguable cases

- `bad_wl_join_request`: the label is on the array, outside the function.
- `bad_uds_transfer_data`: only a tester that passed security access gets here; there is still no check of the image.
- `bad_slot_recovery`: the RSA signature is checked, but over a SHA-1 digest; an attack needs a collision.
- `bad_vault_backup`: whether the final `memset` is removed depends on the compiler.
- `bad_sns_handshake`: the buffer is wiped on the normal path and left only on one error path.
- `bad_gw_setpoint`: could also be called verify-ignored; the tag is never checked at all.
- `bad_cfg_unseal`: mbedTLS clears the output when the tag is wrong, so the damage is smaller than it looks.
- `bad_sns_upload`: the nonce is random, but serves two messages under one key.
- `bad_wl_downlink`, `bad_sns_command`: early-exit compare of a MAC over a slow radio or bus; hard to exploit.
- `ok_wl_session_keys`: uses ECB on single blocks to derive keys, as LoRaWAN 1.0 does.
- `ok_slot_crash_tag`: uses SHA-1, but only to group crash reports.
- `ok_rtu_retry_gap`: uses `rand()`, but only for bus timing.
- `ok_hub_admin_key`: Argon2id with 4 MiB, less than usually advised, because of the RAM.
- `ok_wifi_apply`: logs whether a password is set, not the password.
- `ok_gw_run_applet`, `ok_slot_run_patch`: signed code is run from RAM without a version check; it is not an installed
  update, so this is not counted as rollback. The same holds for `bad_slot_run_patch`.
