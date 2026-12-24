# tagfirst

A static analyzer for the crypto and length-handling mistakes that break embedded C firmware, especially secure bootloaders. It parses with tree-sitter, runs taint and range analysis across function calls, and shows the path from an untrusted input to the faulty line.

Here is a real finding on a practice bootloader included in this repository:

```
vulnerable/update.c:38  high  length-overflow  CWE-190
  h.fw_len + h.notes_len can wrap past 2^32 and pass this check
    1  vulnerable/update.c:35  read from outside by uart_read()
       | uart_read(&h, sizeof(h));
    2  vulnerable/update.c:38  compared here: h.fw_len + h.notes_len > IMAGE_MAX
       | if (h.fw_len + h.notes_len > IMAGE_MAX)
  fix: Compare without adding: `len > MAX - offset` instead of `len + offset >
       MAX`. Before subtracting, check that the length is at least that large.
```

Both lengths come from the update header the attacker sends. Added together in a 32-bit `uint32_t`, they wrap, so a `fw_len` near `0xFFFFFFFF` passes the bound check and then overflows the image buffer. There is a test in this repository that builds the bootloader and sets the bug off: `fw_len = 0xFFFFFFF0`, and AddressSanitizer aborts on the overflow. The fixed variant rejects the same input.

## Why this and not grep

The header is read in one function, checked in another, and the length is used in a third. A regex cannot follow that, and it cannot tell a nonce built from the TRNG apart from one built from a boot counter. tagfirst tracks, per value: its range, whether it came from an untrusted source, whether a signature or MAC has covered it, and what has been done to it (encrypted, hashed, compared, zeroed). It carries that across calls with per-function summaries, so a bound learned inside `if (!valid_len(n)) return;` reaches the `memcpy` two functions away.

## Install and run

```
git clone <this repo> && cd tagfirst
python -m venv .venv && . .venv/bin/activate
pip install -e .
tagfirst path/to/firmware/src
```

Python 3.11 or newer. The only runtime dependencies are tree-sitter and tree-sitter-c.

Output is readable text by default, or `-f json`, `-f sarif` for GitHub code scanning, or `-f html` for a self-contained report with the source and the taint path drawn over it. `--since <commit>` shows only findings introduced since a revision, which is the mode to run during a competition against your own design. Inline suppression is `// tagfirst: ignore[rule-id] reason`, and `--baseline` hides a recorded set.

## What it checks

Seventeen rules, each with a CWE number and a fix. Nonce and IV reuse (constant, zeroed, reset on boot, or the same nonce and key across two calls). Encryption without authentication, and plaintext used before the tag is checked. A signature or MAC result that is ignored, or checked after the flash write or the jump. Missing or bypassable rollback checks, and time-of-check-to-time-of-use between a verify and a boot. Hardcoded keys, weak key derivation, and non-constant-time comparison of secrets. Attacker-controlled lengths into copies, integer overflow and signed/unsigned confusion in length arithmetic. Secrets left in RAM or printed. Predictable randomness for security values.

It knows the common embedded crypto APIs: wolfCrypt, mbedTLS and PSA, TinyCrypt, BearSSL, Monocypher, and vendor HAL calls for the MAX78000 and MSPM0 parts used in MITRE's eCTF. That knowledge lives in `src/tagfirst/apis.toml`; a project adds its own functions in a `tagfirst.toml` at its root, with no code change. See CONTRIBUTING.md.

## Results

Numbers regenerate with `python eval/numbers.py`; each is listed with the command that produces it.

On a labelled corpus of 65 positive cases and 55 tricky negatives (`eval/score.py`), precision and recall are both 1.00. That corpus was used while writing the rules, so it flatters the tool. A second corpus of 23 cases was written afterwards and never used to change a rule (`eval/score.py corpus/heldout`): precision 1.00, recall 0.83, with four cases missed and reported below.

On the practice bootloader, all 17 planted bugs are found with no false positive, and the fixed variant comes back clean (`eval/score.py --range`). Fourteen of the seventeen have a test that builds the target and sets the bug off on the host (`pytest range/attacks`): a tampered image boots on the weak bootloader and is refused by the fixed one, AddressSanitizer catches the overflows, two telemetry messages from separate boots reuse a keystream, the timing of the MAC comparison leaks its first byte.

On real public code it was run over MCUboot, wolfBoot, the Crazyflie drone firmware, and the Trezor firmware, treated as untrusted data and never built. Speed is around 1,200 to 3,700 lines per second on one core. A sample of findings across eight public eCTF designs was triaged by hand: of the findings in a design's own firmware (not vendored libraries), 45% point at something worth changing and another 10% are true but harmless, for example a test vector with a fixed key. The rest are wrong, mostly `secret-not-wiped` on buffers that do not hold secrets and `verify-ignored` on wrapper macros the parser could not see through. Full counts in `eval/triage.py`.

Compared with cppcheck and semgrep on the same corpus (`eval/compare.py`): cppcheck's default checks and semgrep's registry C rules find none of these bugs, because they are about data flow and crypto usage rather than local patterns. A community semgrep rule set for C finds about a third of them and is noisier on the negatives. cppcheck is better than tagfirst at the things it is built for, such as uninitialized reads and array bounds with constant indices, which tagfirst does not check.

## Limits

Firmware rarely preprocesses cleanly, so tagfirst does not preprocess: it parses each file as written and resolves names across the tree. A macro it cannot expand is a blind spot, which is where most of the wrong `verify-ignored` results come from. It does not reason about two lengths at once, so an offset and a length each bounded on its own but not together is missed (one of the four held-out misses). It does not follow a value through a `void *` that is cast back to an unrelated type, through hand-rolled assembly, or through a function pointer whose targets it cannot enumerate. Loops are analyzed by widening, so a bound that depends on an exact iteration count is approximate. It assumes a 32-bit target. It finds the classes of bug listed above and nothing else: it is not a memory-safety checker and will not catch a use-after-free.

The three planted bugs without a one-input confirmation are the ones that need an argument rather than a crash: the image key reuses a nonce, a four-digit PIN is run through one hash, and a `memset` that the compiler may delete. The harness demonstrates each structurally but not as a single failing input.

## The practice range

`range/` is a self-contained drone bootloader in two variants, vulnerable and fixed, that compile with gcc and run on the host through a thin simulated flash and UART layer (`make` in `range/`). Each planted bug is documented in `range/ANSWERS.md`. The host tools in `range/tools/` package and sign updates; the tests in `range/attacks/` demonstrate each bug against the local build only. Nothing there targets a real device, and there is no payload code.

## Layout

The analyzer is in `src/tagfirst/`: `project.py` builds the symbol tables, `lower.py` turns functions into basic blocks, `domain.py` and `engine.py` are the abstract interpreter, `rules.py` is the checks, `models.py` and `apis.toml` are the library knowledge. Tests are in `tests/`, the corpora and scoring in `corpus/` and `eval/`.

## Licence and credits

MIT, in LICENSE. The practice range vendors TinyCrypt (Intel, BSD-3-Clause) under `range/third_party/`, with its licence.
