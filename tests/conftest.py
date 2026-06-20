import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT))
FIXTURES = ROOT / "fixtures"


def pytest_configure(config):
    try:
        from scripts.generate_fixtures import main as gen

        gen()
    except Exception:
        pass
