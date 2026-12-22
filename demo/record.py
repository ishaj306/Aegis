"""Record one real run per case for the page's first view:  python -m demo.record

The page shows these, labelled as recorded, until the API has woken up.
"""

import json
from pathlib import Path

from . import gateway
from .agent import CASES
from .server import public_case

out = {"cases": [public_case(c) for c in CASES.values()], "runs": {k: gateway.run(k, c.attack, {}) for k, c in CASES.items()}}
path = Path(__file__).parent / "web" / "recorded.json"
path.write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
print(f"wrote {path} ({path.stat().st_size // 1024} KB)")
