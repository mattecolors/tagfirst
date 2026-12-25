# Labelled cases

Labels are the `// expect: RULE` comments in the sources. Stubs are in fw.h.

Check: `for f in *.c; do gcc -std=gnu11 -fsyntax-only -Wall -I. $f; done`

| function | file | rule | reason |
|---|---|---|---|
| bad_set_led_slot | console_regs.c | tainted-length | UART byte indexes a 16-entry table unbounded |
| ok_set_led_slot | console_regs.c | correct | index masked to table size |
| bad_read_note | console_regs.c | length-overflow | n - 2 wraps when n < 2, after the upper bound check |
| ok_read_note | console_regs.c | correct | n checked from both sides before subtracting |
| bad_load_app | console_regs.c | unverified-image | UART download written to the app slot and run with no check |
| bad_cmd_rename | console_regs.c | format-string | host-set name used as the format |
| ok_cmd_rename | console_regs.c | correct | name passed through %s |
| bad_cfg_patch | hal_node.c | tainted-length | offset and length bounded separately, sum can pass the end |
| ok_cfg_patch | hal_node.c | correct | sum bounded, 16-bit operands cannot wrap |
| bad_banner_update | hal_node.c | signed-length | negative int16 passes the upper check and becomes a huge receive size |
| ok_banner_update | hal_node.c | correct | negative and zero rejected |
| bad_maint_enter | hal_node.c | timing-compare | memcmp on the service token |
| ok_maint_enter | hal_node.c | correct | constant-time compare of token |
| bad_login_challenge | hal_node.c | weak-rng | challenge built from the tick counter |
| bad_recovery_flash | esp_updater.c | unverified-image | serial data written to the factory app partition with no authenticity check |
| bad_update_inplace | esp_updater.c | verify-after-use | app partition overwritten before the signature check |
| ok_update_signed | esp_updater.c | correct | RAM image verified, version checked, then written |
| bad_apply_package | esp_updater.c | rollback | version compared only with a field from the same image |
| ok_apply_package | esp_updater.c | correct | compared with the stored version as well as min_version |
| bad_load_device_key | esp_updater.c | secret-logged | device key hex-dumped to the log |
| ok_load_device_key | esp_updater.c | correct | logs only the length and error code, key wiped |
| bad_console_echo | esp_updater.c | format-string | UART text used as the log format |
| ok_console_echo | esp_updater.c | correct | UART text passed through %s |
| bad_write_history | zephyr_tag.c | length-overflow | len - 3 wraps for writes shorter than 3 |
| ok_write_history | zephyr_tag.c | correct | minimum and maximum length checked |
| bad_send_status | zephyr_tag.c | nonce-reuse | all-zero GCM nonce |
| ok_send_status | zephyr_tag.c | correct | nonce from an NVS counter persisted before use |
| bad_write_unlock | zephyr_tag.c | timing-compare | early-exit PIN loop in a helper |
| ok_write_unlock | zephyr_tag.c | correct | accumulating compare |
| bad_write_label | zephyr_tag.c | format-string | peer-written label passed to printk as format |
| bad_report_state | max78k_lock.c | nonce-reuse | GCM IV built only from fixed values |
| ok_report_state | max78k_lock.c | correct | IV includes a two-slot flash counter |
| bad_plugin_install | max78k_lock.c | verify-toctou | hashes external flash, then re-reads it to program |
| ok_plugin_install | max78k_lock.c | correct | one RAM copy is verified and programmed |
| bad_pair_reader | max78k_lock.c | hardcoded-key | pairing HMAC key is a constant in the source |
| bad_export_with_pin | max78k_lock.c | weak-kdf | PBKDF2 with 10 iterations on a PIN |
| ok_export_with_pin | max78k_lock.c | correct | 310000 iterations passed through a helper |
| bad_issue_ticket | max78k_lock.c | weak-rng | access ticket from rand() |
| ok_issue_ticket | max78k_lock.c | correct | TRNG with checked return |
| bad_cmd_set_tag | mspm0_probe.c | signed-length | int8 length passes when negative, loop uses it as uint8 |
| ok_cmd_set_tag | mspm0_probe.c | correct | unsigned length bounded |
| bad_cmd_load_cal | mspm0_probe.c | unauth-crypto | AES-CTR calibration applied with no MAC |
| bad_open_session | mspm0_probe.c | secret-not-wiped | derived session key left on the stack on success |
| ok_open_session | mspm0_probe.c | correct | key wiped on all paths |
| bad_send_reading | mspm0_probe.c | weak-crypto | CCM tag of 4 bytes |
| ok_send_alarm | mspm0_probe.c | correct | 8-byte tag, counter nonce, separate key |
| ok_cmd_update | ctf_boot.c | correct | signature and version checked before flashing |
| bad_cmd_update_ex | ctf_boot.c | unverified-image | header flag from the host skips the signature check |
| ok_cmd_update_ex | ctf_boot.c | correct | flag only changes a message |
| bad_cmd_install | ctf_boot.c | verify-ignored | ECC verify out-parameter never tested (in quick_verify) |
| ok_cmd_install | ctf_boot.c | correct | return code and verify result both tested |
| bad_cmd_stream | ctf_boot.c | verify-after-use | app slot written, then verified |
| bad_boot_from_nor | ctf_boot.c | verify-toctou | verified RAM copy, programs from a second NOR read |
| ok_boot_from_nor | ctf_boot.c | correct | staged in internal flash, verified and copied from the same region |
| bad_cmd_restore | ctf_boot.c | rollback | old version only produces a warning |
| bad_parse_byte | drone_link.c | tainted-length | frame length up to 255 fills a 64-byte buffer |
| ok_parse_byte | drone_link.c | correct | length bounded in the length state |
| bad_handle_waypoint | drone_link.c | signed-length | negative slot passes the upper bound and indexes the array |
| ok_handle_waypoint | drone_link.c | correct | unsigned cast rejects negatives |
| bad_handle_mode | drone_link.c | timing-compare | memcmp on the frame MAC |
| ok_handle_mode | drone_link.c | correct | crypto_verify16 |
| bad_handle_arm | drone_link.c | weak-crypto | CRC16 is the only integrity check on an arm command |
| bad_on_cfg_chunk | radio_tlm.c | length-overflow | 32-bit off + len wraps |
| ok_on_cfg_chunk | radio_tlm.c | correct | subtraction form of the bound |
| bad_send_telemetry | radio_tlm.c | nonce-reuse | CCM counter restarts at zero each boot under a fixed key |
| ok_send_event | radio_tlm.c | correct | persisted boot epoch plus message counter |
| bad_send_log | radio_tlm.c | unauth-crypto | CBC ciphertext sent with no tag |
| bad_new_link_key | radio_tlm.c | rng-ignored | PRNG failure ignored, buffer used as key |
| ok_new_link_key | radio_tlm.c | correct | PRNG result checked, buffer wiped |
| bad_cb_seal_header | cryptobox.c | nonce-reuse | constant GCM IV |
| ok_cb_seal_record | cryptobox.c | correct | random IV with checked return |
| bad_cb_load_settings | cryptobox.c | verify-ignored | GCM decrypt result overwritten without being tested |
| ok_cb_load_record | cryptobox.c | correct | helper status tested by the caller |
| bad_cb_seal_for | cryptobox.c | secret-not-wiped | early return skips wiping the subkey |
| ok_cb_seal_for | cryptobox.c | correct | every path goes through the wipe |
| bad_cb_store_table | cryptobox.c | weak-crypto | AES-ECB over a data table (HMAC present) |
| ok_cb_key_check_value | cryptobox.c | correct | single-block ECB for a key check value |
| bad_cb_seal_note | cryptobox.c | rng-ignored | DRBG return cast away, buffer used as IV |
| bad_set_network_field | provision.c | tainted-length | strcpy of console value into ssid |
| ok_set_network_field | provision.c | correct | strlen checked before strcpy |
| bad_import_bundle | provision.c | hardcoded-key | secretbox key is a constant array |
| bad_save_with_serial | provision.c | weak-kdf | single SHA-256 of the serial as key |
| ok_save_with_passphrase | provision.c | correct | crypto_pwhash with random salt |
| bad_make_storage_key | provision.c | secret-logged | new key printed in hex |
| ok_make_identity | provision.c | correct | only the public key is printed |
| bad_send_report | bear_gateway.c | unauth-crypto | AES-CTR payload sent with no tag |
| bad_on_command | bear_gateway.c | verify-ignored | br_gcm_check_tag result dropped |
| ok_on_command | bear_gateway.c | correct | tag result gates the action |
| ok_on_bulk_command | bear_gateway.c | correct | HMAC over IV and ciphertext checked in constant time before decrypt |
| bad_sign_heartbeat | bear_gateway.c | hardcoded-key | HMAC key is a string literal |
| bad_new_session_token | bear_gateway.c | weak-rng | DRBG seeded only with the tick count |
| ok_gateway_rng_init | bear_gateway.c | correct | DRBG seeded by the system seeder, failure handled |
| bad_update_run | extflash_update.c | verify-after-use | state machine programs before the signature state |
| bad_update_chunked | extflash_update.c | verify-toctou | re-reads external flash after verifying the RAM copy |
| ok_update_apply | extflash_update.c | correct | verify, version check and program from one RAM copy |
| bad_update_apply_checked | extflash_update.c | rollback | unsigned difference compared below zero, never true |
| ok_update_in_pieces | extflash_update.c | correct | chunked programming from the verified RAM copy |
| bad_exec_signed | psa_vault.c | verify-ignored | signature status not tested before acting |
| ok_exec_mac | psa_vault.c | correct | MAC status goes through a helper into the condition |
| bad_unlock_vault | psa_vault.c | weak-kdf | PBKDF2 cost 100 |
| ok_unlock_vault | psa_vault.c | correct | cost 210000 |
| bad_tag_export | psa_vault.c | secret-not-wiped | exported raw key left on the stack |
| bad_derive_link | psa_vault.c | secret-logged | bytes of the derived key printed |
| bad_create_data_key | psa_vault.c | rng-ignored | psa_generate_random status ignored |
| ok_create_data_key | psa_vault.c | correct | status checked before import |
