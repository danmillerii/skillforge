import os
import subprocess
import sys
import tempfile

import pytest

# Make the skillforge package importable regardless of CWD / install state.
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

VALID_MANIFEST = (
    '{"name": "skillforge_test", "version": "0.1", '
    '"description": "test", "permissions": '
    '{"network": [], "read": [], "write": [], "secrets": []}}'
)


@pytest.fixture
def skill(tmp_path):
    """Factory: build a skill dir from main.py source + manifest."""
    def _make(main_src, manifest=VALID_MANIFEST, extra_files=None):
        _make.n += 1
        d = tmp_path / f"skill_{_make.n}"
        d.mkdir()
        (d / "main.py").write_text(main_src)
        if manifest is not None:
            (d / "manifest.json").write_text(manifest)
        for name, content in (extra_files or {}).items():
            (d / name).write_text(content)
        return str(d)
    _make.n = 0
    return _make


@pytest.fixture(scope="session", autouse=True)
def leak_check():
    """Assert no skillforge containers or temp dirs survive the suite."""
    yield
    # leftover containers
    out = subprocess.run(
        ["docker", "ps", "-a", "--format", "{{.Names}}",
         "--filter", "name=skillforge-"],
        capture_output=True, text=True)
    leftovers = [ln for ln in out.stdout.splitlines() if ln.strip()]
    # leftover temp dirs
    tmproot = tempfile.gettempdir()
    leftover_dirs = [
        e for e in os.listdir(tmproot)
        if e.startswith("skillforge_")
    ]
    assert not leftovers, f"leftover skillforge containers: {leftovers}"
    assert not leftover_dirs, f"leftover skillforge temp dirs: {leftover_dirs}"
