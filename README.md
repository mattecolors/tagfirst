# tagfirst

A static analyzer for the crypto and length-handling mistakes that break embedded C firmware, especially secure bootloaders. It parses with tree-sitter, runs taint and range analysis across function calls, and shows the path from an untrusted input to the faulty line.

![Part of an HTML report: numbered markers join the line that reads external flash to the line that writes it](docs/report.png)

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
git clone https://github.com/mattecolors/tagfirst && cd tagfirst
python -m venv .venv && . .venv/bin/activate
pip install -e .
tagfirst path/to/firmware/src
```

Python 3.11 or newer. The only runtime dependencies are tree-sitter and tree-sitter-c. To run the tests, which build the practice bootloader with gcc:

```
pip install -e '.[test]'
pytest tests range/attacks
```

Output is readable text by default, or `-f json`, `-f sarif` for GitHub code scanning, or `-f html` for a self-contained report with the source and the taint path drawn over it. `--since <commit>` shows only findings introduced since a revision, which is the mode to run during a competition against your own design. Inline suppression is `// tagfirst: ignore[rule-id] reason`, and `--baseline` hides a recorded set.

## What it checks

Sixteen rules, each with a CWE number and a fix. Nonce and IV reuse (constant, zeroed, reset on boot, or the same nonce and key across two calls). Encryption without authentication, and plaintext used before the tag is checked. A signature or MAC result that is ignored, or checked after the flash write or the jump. Missing or bypassable rollback checks, and time-of-check-to-time-of-use between a verify and a boot. Hardcoded keys, weak key derivation, and non-constant-time comparison of secrets. Attacker-controlled lengths into copies, integer overflow and signed/unsigned confusion in length arithmetic. Secrets left in RAM or printed. Predictable randomness for security values.

It knows the common embedded crypto APIs: wolfCrypt, mbedTLS and PSA, TinyCrypt, BearSSL, Monocypher, and vendor HAL calls for the MAX78000 and MSPM0 parts used in MITRE's eCTF. That knowledge lives in `src/tagfirst/apis.toml`; a project adds its own functions in a `tagfirst.toml` at its root, with no code change. See CONTRIBUTING.md.

## Results

Numbers regenerate with `python eval/numbers.py`; each is listed with the command that produces it.

There are three sets of labelled cases. A finding counts only if it names the right rule on the right line.

| Cases | Bugs | Correct code | Precision | Recall |
| --- | --- | --- | --- | --- |
| `corpus/fresh`, first run | 21 | 12 | 0.95 | 0.86 |
| `corpus/heldout`, first run | 23 | 12 | 0.85 | 0.74 |
| `corpus/dev` | 65 | 55 | 1.00 | 1.00 |

The dev set was used while writing the rules, so it only shows that nothing has regressed. The heldout set was written after the rules were first finished (git tag `rules-frozen`), but the analyzer was changed after its first run and now scores 1.00 and 0.83 on it, so it no longer counts as unseen. The fresh set was written and committed after that last change and has been run against it without further tuning. All three were written for this project and are small, so read them as a rough guide.

The three misses in the fresh set: a `static const` nonce with no initializer, which C sets to zero; an image written to flash with no signature check when it arrives through a shared global struct; and an unsigned subtraction reported at the line that uses the result instead of the line that wraps, which also accounts for the one false positive.

On the practice bootloader, all 17 planted bugs are found with no false positive, and the fixed variant comes back clean (`eval/score.py --range`). Fourteen of the seventeen have a test that builds the target and sets the bug off on the host (`pytest range/attacks`): a tampered image boots on the weak bootloader and is refused by the fixed one, AddressSanitizer catches the overflows, two telemetry messages from separate boots reuse a keystream. The MAC comparison leak is shown in the simulator's cycle count, not on real hardware. The bootloader and its bugs were written alongside the analyzer, so finding all 17 is a regression test and not evidence about other people's code.

On real public code it was run over MCUboot, wolfBoot, the Crazyflie drone firmware, and the Trezor firmware, treated as untrusted data and never built. Speed is around 1,200 to 3,700 lines per second on one core. All 48 findings from public eCTF designs were read and judged one at a time by a language model; no person has checked those verdicts. Of the 22 in a design's own firmware, 10 point at something worth changing, 2 are true but harmless, and 10 are wrong. Counting vendored libraries and test code it is 10, 17 and 21. The wrong ones are mostly `secret-not-wiped` on buffers that do not hold secrets and `verify-ignored` on wrapper macros the parser could not see through. Full counts in `eval/triage.py`.

Compared with cppcheck and semgrep on the same corpus (`eval/compare.py`): cppcheck's default checks and semgrep's registry C rules find none of these bugs, because they are about data flow and crypto usage rather than local patterns. The [0xdea](https://github.com/0xdea/semgrep-rules) semgrep rules for C flag 34 of the 106 buggy functions and 24 of the 79 correct ones. That count is generous to every tool: any remark inside a buggy function is a hit. cppcheck is better than tagfirst at the things it is built for, such as uninitialized reads and array bounds with constant indices, which tagfirst does not check.

## Limits

Firmware rarely preprocesses cleanly, so tagfirst does not preprocess: it parses each file as written and resolves names across the tree. A macro it cannot expand is a blind spot, which is where most of the wrong `verify-ignored` results come from. It does not reason about two lengths at once, so an offset and a length each bounded on its own but not together is missed. It does not follow a value through a `void *` that is cast back to an unrelated type, through hand-rolled assembly, or through a function pointer whose targets it cannot enumerate. Loops are analyzed by widening, so a bound that depends on an exact iteration count is approximate. It assumes a 32-bit target. It finds the classes of bug listed above and nothing else: it is not a memory-safety checker and will not catch a use-after-free.

The three planted bugs without a one-input confirmation are the ones that need an argument rather than a crash: the image key reuses a nonce, a four-digit PIN is run through one hash, and a `memset` that the compiler may delete. The harness demonstrates each structurally but not as a single failing input.

## The practice range

`range/` is a self-contained drone bootloader in two variants, vulnerable and fixed, that compile with gcc and run on the host through a thin simulated flash and UART layer (`make` in `range/`). Each planted bug is documented in `range/ANSWERS.md`. The host tools in `range/tools/` package and sign updates; the tests in `range/attacks/` demonstrate each bug against the local build only. Nothing there targets a real device, and there is no payload code.

## Layout

The analyzer is in `src/tagfirst/`: `project.py` builds the symbol tables, `lower.py` turns functions into basic blocks, `domain.py` and `engine.py` are the abstract interpreter, `rules.py` is the checks, `models.py` and `apis.toml` are the library knowledge. Tests are in `tests/`, the corpora and scoring in `corpus/` and `eval/`.

## Licence and credits

MIT, in LICENSE. The practice range vendors TinyCrypt (Intel, BSD-3-Clause) under `range/third_party/`, with its licence.
