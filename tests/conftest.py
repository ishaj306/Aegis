import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _catalog_dir() -> str | None:
    if os.environ.get("SENTINEL_CATALOG_DIR"):
        return os.environ["SENTINEL_CATALOG_DIR"]
    try:
        import sentinel_sandbox
        return str(Path(sentinel_sandbox.__file__).parent / "catalog")
    except ImportError:
        return None


CATALOG = _catalog_dir()
if CATALOG:
    os.environ.setdefault("SENTINEL_CATALOG_DIR", CATALOG)

needs_catalog = pytest.mark.skipif(CATALOG is None, reason="Sentinel catalogue not available")


@pytest.fixture
def policy():
    from aegis.policy import parse
    return parse((ROOT / "config" / "policy.yaml").read_text(encoding="utf-8"))
