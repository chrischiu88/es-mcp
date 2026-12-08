import os

import pytest

# Tests call tools hundreds of times from one caller; the real default (60/min) would trip the limiter.
os.environ.setdefault('ES_MCP_RATE_PER_MINUTE', '6000')


@pytest.fixture(autouse=True)
def _fresh_server_state():
    import server
    server.BUCKETS.clear()
    server.CURSORS.clear()
    server.FIELD_CAPS_CACHE.clear()
    server.INDEX_STATS_CACHE.clear()
    yield


@pytest.fixture(autouse=True)
def _audit_capture(caplog):
    """The audit logger does not propagate to the root logger (the SDK configures it), so attach pytest's handler directly."""
    import server
    server.AUDIT.addHandler(caplog.handler)
    yield
    server.AUDIT.removeHandler(caplog.handler)
