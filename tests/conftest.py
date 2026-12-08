import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from aegis.broker import Broker  # noqa: E402
from aegis.identity import issue_token  # noqa: E402
from aegis.models import ToolCall  # noqa: E402
from aegis.sandbox import execute  # noqa: E402
from aegis.settings import Settings  # noqa: E402


@pytest.fixture
def settings(tmp_path):
    pol = tmp_path / "policy.yaml"
    shutil.copy(ROOT / "config" / "policy.yaml", pol)
    return Settings(policy_path=pol, tools_path=ROOT / "config" / "tools.yaml",
                    audit_path=tmp_path / "audit.jsonl", checkpoint_every=5,
                    audit_key=b"test-audit-key", identity_key=b"test-id-key")


@pytest.fixture
def broker(settings):
    b = Broker(settings, execute)
    yield b
    b.close()


@pytest.fixture
def agent(broker, settings):
    """agent('finance-agent', 'sess')(tool, **args) -> broker output"""
    def make(agent_id, session="s1", user_request=None):
        tok = issue_token(settings.identity_key, agent_id, settings.audience)

        def call(tool, **args):
            return broker.handle(ToolCall(tool, args, agent_id, session, tok, user_request))
        return call
    return make
