# Labelled firmware test set

Twelve C modules written in the style of twelve unrelated firmware projects, for
measuring a static analyser that looks for security mistakes in embedded C.
All of it is invented; no file is taken from or aimed at a real product.

- `bad_*`: 38 functions, two for each of 19 rules, one mistake in each.
- `ok_*`: 38 functions doing a similar job correctly. A report in one is a false alarm.
- Other functions are helpers, unlabelled and meant to be correct.
- `fw.h`: stand-in types and prototypes for the SDKs and crypto libraries.
- `check.py`: checks counts, label placement and `gcc -fsyntax-only`.

The line a reviewer would point at ends in `// expect: RULE`. Several mistakes
involve two lines (flash write and late check, for instance), so score by function
and rule, not by exact line. For a hard-coded key at file scope the label is on the
array and belongs to the one `bad_` function that uses it.
Strip the labels and the `bad_`/`ok_` prefixes if the tool might read them.

## Origin

Written and labelled by a language model that had not seen the analyser, its rules
beyond their names and one-line meanings, or its other test data. No person has
reviewed the code or the labels. The code has been compiled for syntax only, never run.

## Arguable cases

- `bad_ota_accept_manifest` (rollback): versions are compared, but only for equality,
  so an older image is still accepted.
- `ok_Fbl_CheckDependenciesAt`: reinstalling the running version is allowed on purpose.
- `ok_ApplyStagedPanel`, `ok_StageFromSd`: the version is compared with an OTP minimum, not
  with the version currently running (the check is in the helper `CheckHeader`).
- `bad_ApplyStaged` (verify-after-use): the late check is still honoured, but the running
  application has been overwritten by then.
- `bad_NodeSendReport` (nonce-reuse): the counter only repeats after a restart. The file
  header says keys outlive restarts and RAM does not.
- `bad_param_set_rx` (signed-length): the negative length comes from a subtraction, so
  length-overflow would also be a fair name.
- `bad_hub_update_ncp` (unverified-image): an unkeyed SHA-256 is checked, which only
  catches transfer errors.
- `bad_Pump_FinishPairing` (secret-not-wiped): only one error path leaves the key behind.
- `ok_ota_run`: writes to the spare partition before the hash is checked, but the signed
  manifest is verified first and the partition is only made bootable at the end.
- `ok_SEC_SelfTest`: uses a constant key and single-block ECB, for a published test vector.
