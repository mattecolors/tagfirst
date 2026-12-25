# Adding to tagfirst

## A crypto or HAL function it does not know

Most additions are data, not code. tagfirst models a function by name in `src/tagfirst/apis.toml`. To teach it your project's functions without touching that file, drop a `tagfirst.toml` at the root of the tree you scan; it is read after the built-in file and wins on a name clash.

Each entry gives a kind and the argument positions, counted from zero. For a function that reads attacker data into a buffer:

```toml
[[api]]
names = ["radio_recv_frame"]
kind = "source"
what = "the radio"
out = 1        # the buffer that receives the data
len = 2        # the byte count, if the call has one
```

For a verify, say which argument is the message and where the pass/fail answer is:

```toml
[[api]]
names = ["my_check_signature"]
kind = "verify"
msg = 1        # the data being authenticated
ok = 0         # return value that means genuine; or result = N for an out-argument
```

The kinds are listed with their fields at the top of `apis.toml`: `source`, `flash_read`, `flash_write`, `encrypt`, `decrypt`, `stream`, `verify`, `set_key`, `hash`, `mac`, `compare`, `kdf`, `rng`, `wipe`, `copy`, `boot`, and a few more. The `[[guess]]` entries at the end match by wildcard on the name, so a function called `uart3_read_blocking` is treated as a source without an entry. Add an exact `[[api]]` when the guess is wrong or the argument positions differ.

After an edit, check that the corpus still scores clean:

```
python eval/score.py
python eval/score.py --range
```

## A new rule

A rule is a dataclass in `src/tagfirst/rules.py` (`RULES`) plus the code that reports it. The reporting hooks are methods on `Rules` that the engine calls at the moment that matters: `nonce`, `key`, `verifying`, `flash_write`, `boot`, `length`, `compare`, `leaving`, and so on. Most rules are a few lines inside an existing hook. Reach for a new hook only if no existing one fires where you need it.

Before writing the rule, add cases to the corpus: positive ones in `corpus/dev/<rule>.c` marked `// expect: your-rule-id`, and `ok_` functions for the cases that must stay quiet. Write the rule until `python eval/score.py` shows it at 1.00 precision and recall, then add a few held-out cases in `corpus/heldout/` and run `python eval/score.py corpus/heldout` to see how it does on code it was not tuned against. Keep the held-out number honest: do not move a case into the dev corpus to make a rule look better. The `corpus/blind*` sets were each scored once before anyone tuned on them, and those first results are in the README. Do not edit their labels, even where one is arguable; a new claim about unseen code needs a new set.

Run the tests with `pytest`. The analyzer tests are in `tests/`; the firmware confirmations in `range/attacks/` need gcc.

## Style

The code is meant to be read by someone learning the tool. Comment the reason a line exists when it is not obvious, not what it does. Prefer a small change in an existing function over a new abstraction.
