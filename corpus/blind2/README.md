# blind2

A labelled set of small C cases for measuring how well a static analyser finds
common mistakes in embedded firmware. 13 modules, one shared header `fw.h`.

* 57 `bad_*` functions, 3 for each of 19 rules, one bug each
* 45 `ok_*` functions that do comparable work correctly

Written and labelled by a language model that had not seen the analyser; not
reviewed by a person. No analyser was run on the files. The only tool used was
`gcc -fsyntax-only`, to find typing errors. Library prototypes in `fw.h` were
written from memory and are shortened; the code has never been linked or run.

## Labels

`// expect: RULE` stands at the end of one line in each `bad_*` function.
`ok_*` functions and helpers have no label; any finding there is a false alarm,
apart from the arguable cases below.

Some rules leave a choice of line. The choice made here:

| Rule | Labelled line |
|---|---|
| nonce-reuse | where the nonce is built or defined; for two uses, the second encryption |
| unauth-crypto | the encrypt or decrypt call |
| unverified-image | the write into the application area, the activation, or the call into the code |
| verify-after-use | the write to the final place |
| verify-toctou | the second read |
| weak-kdf | the call that takes the weak input or the low count |
| weak-rng | where the predictable source enters or is stored |
| weak-crypto | the weak primitive, or the comparison of the short tag |

Scoring by function (rule found anywhere inside the labelled function) is fairer
than scoring by exact line for these rules.

## Arguable cases

1. `bad_ota_run` (esp_doorcam.c, unverified-image): only the inactive OTA slot is
   written and `esp_ota_end` checks the image format; if the manifest came over
   authenticated TLS, some would accept the digest. Label is on the activation.
2. `bad_Transfer` (s32k_uds_prog.c) and `bad_cartridge_load` (samd21_bootldr.c),
   verify-after-use: harmless if something outside the file refuses to start an
   application after a failed check. Nothing in the files says so.
3. `bad_on_desk_open` (lock_ble_session.c, weak-crypto): a 4 byte tag is common in
   low-power radio protocols and can be accepted with strict rate limiting.
4. `bad_fota_done` (tracker_psa.c, rollback): MCUboot can be configured to prevent
   downgrades itself. There is also a version comparison, for equality only.
5. `bad_staged_install` (samd21_bootldr.c, rollback): there is a comparison, but both
   sides come from the same manifest.
6. `bad_first_boot_key` (same54_broker.c, weak-kdf): HKDF is a sound function; the
   problem is that its only input is the readable chip serial number.
7. `bad_InstallerKey` (meter_hes_link.c, weak-kdf): the low iteration count sits in a
   macro and is passed through a helper, so the label is on the helper call.
8. `bad_license_accept` (ra6m4_plc_io.c, weak-crypto): label is on the SHA-1 call; the
   signature check that names SHA-1 a few lines below is an equally good place.
   Exploiting it needs a chosen-prefix collision with the signer's cooperation.
9. `bad_wifi_join` (esp_doorcam.c, secret-logged): the secret is a Wi-Fi passphrase,
   not a raw key.
10. `bad_serviceLogin` (msp432_pinpad.c, timing-compare): the password is also stored in
    clear, which no rule here covers.
11. `bad_uplink_seal` (probe_l4_update.c, nonce-reuse): the function alone looks fine; the
    bug depends on the file-scope counter and on the key being persistent.
12. `ok_publish_position` (tracker_psa.c): random nonce, then the same nonce with one bit
    flipped. Correct, but a tool may reasonably ask for a look.
13. `ok_fota_done` and other update functions raise the version floor before the new
    image has proven that it boots. That is a design choice, not a rollback bug.
14. `ok_backup_open` (hub_vault.c): uses the interactive Argon2id limits, which is the
    lower of the usual presets.
15. `bad_make_join_secret` and `bad_new_claim_secret` (rng-ignored) return `void`, so the
    failure can not be reported at all. One of the two casts the result to `(void)`.
