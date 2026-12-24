import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = """
void uart_read(void*, unsigned);
void *memcpy(void*, const void*, unsigned long);
char buf[16];
char src[4096];
void f(void) { unsigned n; uart_read(&n, 4); memcpy(buf, src, n); }
"""


def run(args, **kw):
    return subprocess.run([sys.executable, "-m", "tagfirst", *args], capture_output=True, text=True,
                          cwd=ROOT, **kw)


def test_exit_codes(tmp_path):
    (tmp_path / "bad.c").write_text(SAMPLE)
    assert run([str(tmp_path / "bad.c")]).returncode == 1
    (tmp_path / "ok.c").write_text("int f(void){return 0;}")
    assert run([str(tmp_path / "ok.c")]).returncode == 0
    assert run([str(tmp_path / "missing.c")]).returncode == 2


def test_json_shape(tmp_path):
    (tmp_path / "bad.c").write_text(SAMPLE)
    out = run(["-f", "json", str(tmp_path / "bad.c")]).stdout
    data = json.loads(out)
    assert data["tool"] == "tagfirst" and data["findings"]
    f = data["findings"][0]
    assert {"rule", "cwe", "file", "line", "steps", "fingerprint"} <= f.keys()


def test_sarif_is_valid(tmp_path):
    (tmp_path / "bad.c").write_text(SAMPLE)
    data = json.loads(run(["-f", "sarif", str(tmp_path / "bad.c")]).stdout)
    assert data["version"] == "2.1.0"
    assert data["runs"][0]["tool"]["driver"]["name"] == "tagfirst"
    assert data["runs"][0]["results"]


def test_suppression(tmp_path):
    code = """
void uart_read(void*, unsigned);
char buf[16];
void f(void) { unsigned n; uart_read(&n, 4);
    memcpy(buf, src, n); // tagfirst: ignore[tainted-length] length is bounded by the caller
}
"""
    (tmp_path / "s.c").write_text(code)
    assert run([str(tmp_path / "s.c")]).returncode == 0


def test_baseline(tmp_path):
    (tmp_path / "bad.c").write_text(SAMPLE)
    base = tmp_path / "base.json"
    assert run(["--write-baseline", str(base), str(tmp_path / "bad.c")]).returncode == 0
    assert run(["--baseline", str(base), str(tmp_path / "bad.c")]).returncode == 0
