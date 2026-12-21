import os
import sys
import tempfile
from pathlib import Path

# Isolate all test data before the package computes DATA_DIR.
_TMP = tempfile.mkdtemp(prefix="exposurecheck-tests-")
os.environ["EXPOSURECHECK_DATA"] = _TMP
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx  # noqa: E402
import pytest  # noqa: E402

from exposurecheck.config import Settings  # noqa: E402
from exposurecheck.vault import Vault  # noqa: E402

EMAIL = "jane.doe+news@gmail.com"


@pytest.fixture
def vault(tmp_path):
    return Vault(tmp_path / "evidence.db")


@pytest.fixture
def settings():
    return Settings(tsa_urls=[], sanctions_lists=["ofac", "un", "uk"])


def mock_transport(routes: dict):
    """routes: {(host, path_prefix): (status, body, headers)}; first prefix match wins."""
    seen = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        for (host, prefix), (status, body, headers) in routes.items():
            if request.url.host == host and request.url.path.startswith(prefix):
                if callable(body):
                    body = body(request)
                if isinstance(body, (dict, list)):
                    import json
                    return httpx.Response(status, json=body, headers=headers or {})
                return httpx.Response(status, content=body if isinstance(body, bytes) else str(body).encode(),
                                      headers=headers or {})
        return httpx.Response(404, content=b"not mocked")
    t = httpx.MockTransport(handler)
    t.seen = seen
    return t
