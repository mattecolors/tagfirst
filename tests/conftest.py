import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "eval"))


@pytest.fixture
def scan_source(tmp_path):
    """Scan a string of C as one file and return (rule, line) pairs."""
    from tagfirst.apis import Apis
    from tagfirst.engine import Engine
    from tagfirst.project import Project

    def run(code: str, apis: Apis | None = None):
        (tmp_path / "t.c").write_text(code)
        findings = Engine(Project([tmp_path / "t.c"], root=tmp_path), apis or Apis()).run()
        return {(f.rule, f.pos.line) for f in findings}, findings

    return run
