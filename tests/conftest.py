"""tests/conftest.py — Shared test configuration.

Sets up a mock HashcatEngine instance so engine tests can build commands
without needing real hashcat/jtr installations.
"""

import sys
from pathlib import Path

# Add project root to path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

# Configure mock tool paths BEFORE any engine import
from core import tool_paths
tool_paths.hashcat_exe = Path("C:/hashcat/hashcat.exe")
tool_paths.hashcat_dir = Path("C:/hashcat")
tool_paths.jtr_dir = Path("C:/john/run")

import pytest
from core.hc_engine import HashcatEngine
from core.jtr_engine import JtrEngine


@pytest.fixture
def hc_engine() -> HashcatEngine:
    engine = HashcatEngine()
    engine.hashcat_exe = Path("C:/hashcat/hashcat.exe")
    engine.hashcat_dir = Path("C:/hashcat")
    return engine

@pytest.fixture
def jtr_engine() -> JtrEngine:
    engine = JtrEngine()
    engine.jtr_dir = Path("C:/john/run")
    return engine

@pytest.fixture
def engine(hc_engine: HashcatEngine) -> HashcatEngine:
    """Geriye uyumlu: Eski testler için HashcatEngine döndürür."""
    return hc_engine


@pytest.fixture(autouse=True)
def _isolated_speed_cache(tmp_path, monkeypatch):
    """Speed tests in the suite must not write the user's temp/speeds.json."""
    import core.estimate as est
    monkeypatch.setattr(est, "SPEEDS_FILE", tmp_path / "speeds.json")
