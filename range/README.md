# Practice range

A small drone bootloader in two variants. `vulnerable/` has seventeen planted bugs,
documented in ANSWERS.md; `fixed/` is the same bootloader without them. Both compile
with gcc and run on the host through `sim/`, which stands in for the flash controller,
UART and CPU reset. No part of this targets a real device.

```
make                 # builds both variants, plain and with AddressSanitizer
pytest attacks       # sets off each planted bug against the build, and checks the fix holds
```

`tools/dronefw.py` packages and signs updates the way a ground station would. The flow
through the bootloader is: a host sends an update over the UART (stdin), the bootloader
verifies and installs it into simulated flash (a file), and `tools/dronefw.py` reads that
flash back to check what happened.

Scan it with the analyzer from the repository root:

```
tagfirst range/vulnerable range/common range/sim/hal.h --root range
```
