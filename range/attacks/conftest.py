import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))


def _built(name: str) -> Path:
    binary = ROOT / "build" / name
    if not binary.exists():
        subprocess.run(["make", f"build/{name}"], cwd=ROOT, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    return binary


@pytest.fixture(scope="session")
def build():
    """Each variant, plain and with sanitizers. Skips the suite if gcc cannot build it."""
    try:
        return {name: _built(name) for name in ("vulnerable", "fixed", "vulnerable-asan", "fixed-asan")}
    except (FileNotFoundError, subprocess.CalledProcessError) as e:
        stderr = getattr(e, "stderr", b"") or b""
        pytest.skip(f"cannot build the range targets: {stderr.decode()[-300:] or e}")


@pytest.fixture
def workdir():
    with tempfile.TemporaryDirectory(prefix="range-") as d:
        yield Path(d)


@pytest.fixture
def keys():
    import dronefw
    return dronefw.make_keystore()
