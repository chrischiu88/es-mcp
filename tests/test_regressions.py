import asyncio
import gzip
import os
from pathlib import Path
import subprocess
import sys

import httpx
import pytest

os.environ.update(
    ES_URL='https://es.invalid:9200',
    ES_API_KEY='synthetic-key',
    MCP_TOKEN='a' * 32,
    ES_INDEX_PATTERNS='siem-*',
)
import server


@pytest.mark.parametrize('token', [
    '',
    'a' * 31,
    'REPLACE_WITH_RANDOM_TOKEN_AT_LEAST_32_CHARACTERS',
    'replace_with_random_token_at_least_32_characters',
])
def test_startup_rejects_unsafe_token(token, tmp_path):
    env = {
        'ES_URL': 'https://es.invalid:9200',
        'ES_API_KEY': 'synthetic-key',
        'ES_INDEX_PATTERNS': 'siem-*',
        'MCP_TOKEN': token,
        'TMPDIR': str(tmp_path),
    }
    # Use an empty working directory so the SDK cannot load a deployment .env.
    result = subprocess.run(
        [sys.executable, '-I', '-B', '-c',
         'import runpy,sys; runpy.run_path(sys.argv[1], run_name="token_test")',
         str(Path(server.__file__).resolve())],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0
    assert 'ValueError: MCP_TOKEN' in result.stderr
    assert 'Traceback' in result.stderr


class ResponseStream(httpx.AsyncByteStream):
    def __init__(self, chunks):
        self.chunks = chunks
        self.reads = 0
        self.closed = False

    async def __aiter__(self):
        for chunk in self.chunks:
            self.reads += 1
            yield chunk

    async def aclose(self):
        self.closed = True


def mock_es(monkeypatch, stream, *, status=200, headers=None):
    real_client = httpx.AsyncClient
    requests = []

    def handler(request):
        requests.append(request)
        return httpx.Response(status, headers=headers, stream=stream)

    transport = httpx.MockTransport(handler)
    monkeypatch.setattr(
        server.httpx, 'AsyncClient',
        lambda **kwargs: real_client(transport=transport, **kwargs),
    )
    monkeypatch.delenv('ES_CA_CERT', raising=False)
    return requests


@pytest.mark.parametrize('encoding', ['gzip', 'deflate', 'br', 'identity, gzip'])
def test_es_rejects_compression_without_reading_body(monkeypatch, encoding):
    # A real gzip payload reproduces the original 8 KiB -> 8 MiB expansion.
    stream = ResponseStream([gzip.compress(b' ' * (8 * 1024 * 1024))])
    mock_es(monkeypatch, stream, headers={'Content-Encoding': encoding})
    with pytest.raises(ValueError, match='Content-Encoding'):
        asyncio.run(server.es('GET', '/_resolve/index/siem-*'))
    assert stream.reads == 0
    assert stream.closed


@pytest.mark.parametrize('encoding', [None, 'identity', ' Identity '])
def test_es_accepts_uncompressed_json_and_requests_identity(monkeypatch, encoding):
    stream = ResponseStream([b'{"hits":', b'{"hits":[]}}'])
    headers = {} if encoding is None else {'Content-Encoding': encoding}
    requests = mock_es(monkeypatch, stream, headers=headers)
    assert asyncio.run(server.es('POST', '/siem-test/_search', {'size': 1})) == {'hits': {'hits': []}}
    assert requests[0].headers['Accept-Encoding'] == 'identity'
    assert requests[0].headers['Authorization'] == 'ApiKey ' + server.ES_KEY
    assert stream.closed


def test_es_accepts_response_exactly_at_limit(monkeypatch):
    payload = b'null' + b' ' * (server.MAX_BYTES - 4)
    stream = ResponseStream(payload[i:i + 32768] for i in range(0, len(payload), 32768))
    mock_es(monkeypatch, stream)
    assert asyncio.run(server.es('GET', '/_resolve/index/siem-*')) is None
    assert stream.closed


def test_es_rejects_overflow_before_appending_and_stops_reading(monkeypatch):
    buffers = []

    class BoundedBuffer(bytearray):
        def __init__(self):
            super().__init__()
            buffers.append(self)

        def extend(self, chunk):
            assert len(self) + len(chunk) <= server.MAX_BYTES, 'Appended oversized response before checking'
            super().extend(chunk)

    chunks = [b' ' * 65536] * (server.MAX_BYTES // 65536 + 2)
    stream = ResponseStream(chunks)
    mock_es(monkeypatch, stream)
    monkeypatch.setattr(server, 'bytearray', BoundedBuffer, raising=False)
    with pytest.raises(ValueError, match='exceeds 1 MiB'):
        asyncio.run(server.es('GET', '/_resolve/index/siem-*'))
    assert len(buffers[0]) == server.MAX_BYTES
    assert stream.reads == server.MAX_BYTES // 65536 + 1
    assert stream.closed


def test_es_http_error_does_not_read_or_expose_upstream_body(monkeypatch):
    stream = ResponseStream([b'synthetic-sensitive-upstream-detail'])
    mock_es(monkeypatch, stream, status=403)
    with pytest.raises(ValueError, match='Elasticsearch HTTP 403') as error:
        asyncio.run(server.es('GET', '/_resolve/index/siem-*'))
    assert 'synthetic-sensitive' not in str(error.value)
    assert stream.reads == 0
    assert stream.closed
