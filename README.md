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

Output is readable text by default, or `-f json`, `-f sarif` for GitHub code scanning, or `-f html` for a self-contained report with the source and the taint path drawn over it. `--since <commit>` shows only findings introduced since a revision, which is the mode to run during a competition against your own design. `--checked` lists everything it recognised and judged, including what was fine, so silence can be told apart from not having looked. Copies of known libraries inside the tree (wolfSSL, mbedTLS, CMSIS and others) are skipped and named in the summary; `--bundled` includes them. Inline suppression is `// tagfirst: ignore[rule-id] reason`, and `--baseline` hides a recorded set.

## What it checks

Nineteen rules, each with a CWE number and a fix. Nonce and IV reuse (constant, zeroed, reset on boot, or the same nonce and key across two calls). Encryption without authentication, and plaintext used before the tag is checked. A signature or MAC result that is ignored, or checked after the flash write or the jump. Missing or bypassable rollback checks, and time-of-check-to-time-of-use between a verify and a boot. Hardcoded keys, weak key derivation, and non-constant-time comparison of secrets. Attacker-controlled lengths into copies, integer overflow and signed/unsigned confusion in length arithmetic. Secrets left in RAM or printed. Predictable randomness for security values, and random generators whose failure goes unnoticed. Broken or weakened algorithms and modes, and tags cut too short. Text from outside used as a format string.

It knows the common embedded crypto APIs: wolfCrypt, mbedTLS and PSA, TinyCrypt, BearSSL, Monocypher, libsodium, and vendor HAL calls, most fully for the MAX78000 and MSPM0 parts used in MITRE's eCTF. That knowledge lives in `src/tagfirst/apis.toml`; a project adds its own functions in a `tagfirst.toml` at its root, with no code change. See CONTRIBUTING.md.

## Results

**On firmware code it has never seen, expect it to find about a third of these bugs.** What it does report is usually right.

That comes from four sets of test modules, each written like files from a dozen different firmware projects and labelled by a language model that had not seen the analyzer; no person has reviewed the labels. Each set was fingerprinted, run once against a frozen commit, and only afterwards used to improve the rules. The first run is the number that means something:

| Set | Bugs | Found on first run | Wrong | Found now |
| --- | --- | --- | --- | --- |
| `corpus/blind` | 60 | 24 | 6 | 59 |
| `corpus/blind2` | 57 | 27 | 8 | 48 |
| `corpus/blind3` | 57 | 22 | 4 | 55 |
| `corpus/blind4` | 38 | 12 | 3 | the first run was this version |

A bug counts as found when the right rule fires in the right function. "Found now" shows what tuning on a set does, and says nothing about new code. The gap between those two columns is the honest measure of how much is left to do: most misses are functions and wrappers it has no description for, which is what `tagfirst.toml` is for.

Other tools on the same four sets (`eval/compare.py`), counted generously, where any remark inside a buggy function is a hit:

| Tool | Buggy functions flagged | Correct functions flagged |
| --- | --- | --- |
| [0xdea](https://github.com/0xdea/semgrep-rules) semgrep rules for C | 103 of 210 | 86 of 174 |
| cppcheck | 1 of 210 | 1 of 174 |
| tagfirst 0.2.0, on `corpus/blind4` only | 12 of 37 | 2 of 38 |
| tagfirst 0.1.0, on `corpus/blind4` only | 5 of 37 | 1 of 38 |

The semgrep rules flag more of the buggy functions, and flag correct ones just as often; they are meant as pointers for a person reading the code. cppcheck looks for other things, such as uninitialized reads and array bounds with constant indices, which tagfirst does not check.

The older sets in `corpus/dev`, `corpus/heldout` and `corpus/fresh` were written for this project and are now regression tests. `python eval/numbers.py` prints the current scores with the command behind each.

On the practice bootloader, all 17 planted bugs are found with no false positive, and the fixed variant comes back clean (`eval/score.py --range`). Fourteen of the seventeen have a test that builds the target and sets the bug off on the host (`pytest range/attacks`): a tampered image boots on the weak bootloader and is refused by the fixed one, AddressSanitizer catches the overflows, two telemetry messages from separate boots reuse a keystream. The MAC comparison leak is shown in the simulator's cycle count, not on real hardware. The bootloader and its bugs were written alongside the analyzer, so finding all 17 is a regression test and not evidence about other people's code.

On real public code it was run over MCUboot, wolfBoot, the Crazyflie drone firmware, and the Trezor firmware, treated as untrusted data and never built. It reads roughly 2,700 to 6,600 lines per second on one core: 8 seconds for MCUboot's 53,000 lines, 31 for Crazyflie's 144,000. wolfBoot gets many `unverified-image` findings, because it copies an image first and checks it at the next boot, which tagfirst cannot see from one run of the code.

For 0.1.0, all 48 findings from public eCTF designs were read and judged one at a time by a language model; no person has checked those verdicts. Of the 22 in a design's own firmware, 10 pointed at something worth changing, 2 were true but harmless, and 10 were wrong (`eval/triage.py`). The findings of 0.2.0 have not been judged again this way.

## Limits

Firmware rarely preprocesses cleanly, so tagfirst does not preprocess: it parses each file as written and resolves names across the tree. A macro it cannot expand is a blind spot, which is where most of the wrong `verify-ignored` results come from. It checks an offset and a length against a buffer together only in simple cases. It does not follow a value through a `void *` that is cast back to an unrelated type, through hand-rolled assembly, or through a function pointer whose targets it cannot enumerate. Loops are analyzed by widening, so a bound that depends on an exact iteration count is approximate. It assumes a 32-bit target. It finds the classes of bug listed above and nothing else: it is not a memory-safety checker and will not catch a use-after-free.

The three planted bugs without a one-input confirmation are the ones that need an argument rather than a crash: the image key reuses a nonce, a four-digit PIN is run through one hash, and a `memset` that the compiler may delete. The harness demonstrates each structurally but not as a single failing input.

## The practice range

`range/` is a self-contained drone bootloader in two variants, vulnerable and fixed, that compile with gcc and run on the host through a thin simulated flash and UART layer (`make` in `range/`). Each planted bug is documented in `range/ANSWERS.md`. The host tools in `range/tools/` package and sign updates; the tests in `range/attacks/` demonstrate each bug against the local build only. Nothing there targets a real device, and there is no payload code.

## Layout

The analyzer is in `src/tagfirst/`: `project.py` builds the symbol tables, `lower.py` turns functions into basic blocks, `domain.py` and `engine.py` are the abstract interpreter, `rules.py` is the checks, `models.py` and `apis.toml` are the library knowledge. Tests are in `tests/`, the corpora and scoring in `corpus/` and `eval/`.

## Licence and credits

MIT, in LICENSE. The practice range vendors TinyCrypt (Intel, BSD-3-Clause) under `range/third_party/`, with its licence.
