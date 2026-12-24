"""Time a scan of any source tree: python eval/speed.py DIR [--exclude GLOB ...]"""

import argparse
import time
from pathlib import Path

from tagfirst.scan import scan

ap = argparse.ArgumentParser(description=__doc__)
ap.add_argument("folder", type=Path)
ap.add_argument("--exclude", action="append", default=[])
args = ap.parse_args()
start = time.perf_counter()
result = scan([args.folder], args.folder.resolve(), exclude=args.exclude)
seconds = time.perf_counter() - start
print(f"{result.line_count} lines in {result.file_count} files, {seconds:.1f} s, "
      f"{result.line_count / seconds:.0f} lines/s, {len(result.findings)} findings")
