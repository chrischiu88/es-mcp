"""P2 features: audit log, per-caller rate limit, named tokens, list_indices detail, describe_sources/authorization. Offline."""
import asyncio
import json
import logging

import httpx
import pytest

from test_p0 import FakeES, START, END, hits
import server

SECRET_MARKERS = ('synthetic-key', 'a' * 32)


@pytest.fixture
def fake(monkeypatch):
    f = FakeES()
    monkeypatch.setattr(server, 'es', f)
    return f


def audit_lines(caplog):
    return [json.loads(r.getMessage()) for r in caplog.records if r.name == 'es_mcp.audit']


def search(**kwargs):
    params = dict(index='logstash-arc-radware-2026.01.01', start=START, end=END)
    params.update(kwargs)
    return asyncio.run(server.search_events(**params))


# ---- 13. audit -------------------------------------------------------------------------------

def test_audit_line_records_caller_query_counts_and_duration(fake, caplog):
    caplog.set_level(logging.INFO, logger='es_mcp.audit')
    fake.search_result = hits(3, total=40)
    search(query='source.ip:192.0.2.1', filters={'event.action': 'drop'})
    [line] = audit_lines(caplog)
    assert line['caller'] == 'default' and line['tool'] == 'search_events' and line['status'] == 'ok'
    assert json.loads(line['args']['query']) == 'source.ip:192.0.2.1'
    assert json.loads(line['args']['index']) == 'logstash-arc-radware-2026.01.01'
    assert (line['returned'], line['total'], line['total_relation'], line['partial']) == (3, 40, 'eq', False)
    assert isinstance(line['duration_ms'], int) and line['ts'].endswith('+00:00')


def test_audit_never_contains_tokens_credentials_cursors_or_event_content(fake, caplog):
    caplog.set_level(logging.INFO, logger='es_mcp.audit')
    fake.search_result = hits(2, total=9)
    fake.search_result['hits']['hits'][0]['_source'] = {'message': 'SECRET-EVENT-TEXT'}
    first = search(limit=2, paginate=True)
    search(limit=2, cursor=first['meta']['next_cursor'])
    text = ' '.join(r.getMessage() for r in caplog.records)
    assert 'SECRET-EVENT-TEXT' not in text and first['meta']['next_cursor'] not in text
    assert all(marker not in text for marker in SECRET_MARKERS)
    assert audit_lines(caplog)[1]['args']['cursor'] == 'set'


def test_audit_records_error_codes_and_failed_calls(fake, caplog):
    caplog.set_level(logging.INFO, logger='es_mcp.audit')
    with pytest.raises(server.McpError):
        search(index='secret-index')
    with pytest.raises(server.McpError):
        search(query='*abc')
    codes = [(l['status'], l['code']) for l in audit_lines(caplog)]
    assert codes == [('error', 'INDEX_NOT_AUTHORIZED'), ('error', 'BAD_QUERY')]


# ---- 13. rate limit --------------------------------------------------------------------------

def test_rate_limit_is_per_caller_and_refills(fake, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger='es_mcp.audit')
    monkeypatch.setattr(server, 'RATE_PER_MINUTE', 3)
    clock = [1000.0]
    monkeypatch.setattr(server.time, 'monotonic', lambda: clock[0])
    for _ in range(3):
        search()
    with pytest.raises(server.McpError) as error:
        search()
    assert error.value.code == 'RATE_LIMITED' and 'retry in about 20 s' in str(error.value)
    reset = server.CALLER.set('analyst-b')
    try:
        search()                                        # another caller has its own bucket
    finally:
        server.CALLER.reset(reset)
    clock[0] += 21
    search()                                            # refilled
    assert [l['code'] for l in audit_lines(caplog) if l['status'] == 'error'] == ['RATE_LIMITED']
    assert {l['caller'] for l in audit_lines(caplog)} == {'default', 'analyst-b'}


# ---- 13. named tokens ------------------------------------------------------------------------

TOK_A, TOK_B = 'b' * 32, 'c' * 32


def test_named_tokens_parse_and_validate(monkeypatch):
    monkeypatch.setenv('MCP_TOKENS', f'alice:{TOK_A}, bob-2:{TOK_B}')
    assert server.load_callers() == {'default': server.TOKEN, 'alice': TOK_A, 'bob-2': TOK_B}
    monkeypatch.delenv('MCP_TOKENS')
    assert server.load_callers() == {'default': server.TOKEN}


@pytest.mark.parametrize('value', [
    'alice', 'alice:short', f'Alice:{TOK_A}', f'default:{TOK_A}', f'alice:{TOK_A},alice:{TOK_B}',
    f'alice:{TOK_A},bob:{TOK_A}', 'alice:' + 'a' * 32, 'alice:REPLACE_WITH_A_RANDOM_VALUE_OF_32_CHARS',
])
def test_bad_named_tokens_rejected_without_echoing_secrets(monkeypatch, value):
    monkeypatch.setenv('MCP_TOKENS', value)
    with pytest.raises(ValueError) as error:
        server.load_callers()
    assert TOK_A not in str(error.value) and 'REPLACE_WITH_A' not in str(error.value)


def test_gate_identifies_callers_and_reports_auth_failures(fake, monkeypatch, caplog):
    caplog.set_level(logging.INFO, logger='es_mcp.audit')
    monkeypatch.setitem(server.CALLERS, 'alice', TOK_A)
    monkeypatch.setitem(server.CALLERS, 'bob', TOK_B)
    monkeypatch.setattr(server.mcp, '_session_manager', None)       # the SDK allows run() once per manager
    app = server.BearerGate(server.mcp.streamable_http_app())
    accept = {'Accept': 'application/json, text/event-stream'}

    async def call(c, token, rid):
        headers = dict(accept, Authorization='Bearer ' + token)
        r = await c.post('/mcp', headers=headers, json={'jsonrpc': '2.0', 'id': rid, 'method': 'tools/call',
                                                         'params': {'name': 'list_indices', 'arguments': {}}})
        return r

    async def scenario():
        async with server.mcp.session_manager.run():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://localhost:8000') as c:
                bad = await c.post('/mcp', headers=dict(accept, Authorization='Bearer ' + 'z' * 32), json={})
                assert bad.status_code == 401 and bad.json() == {'error': 'unauthorized', 'code': 'MCP_AUTH_FAILED'}
                assert (await c.post('/mcp', json={})).status_code == 401
                results = [await call(c, TOK_A, 1), await call(c, TOK_B, 2), await call(c, 'a' * 32, 3)]
                assert all(r.status_code == 200 and 'result' in r.json() for r in results), [r.text for r in results]
    asyncio.run(scenario())
    assert [l['caller'] for l in audit_lines(caplog) if l['event'] == 'tool_call'] == ['alice', 'bob', 'default']
    failures = [l for l in audit_lines(caplog) if l['event'] == 'auth_failed']
    assert len(failures) == 2 and all(set(l) == {'ts', 'event', 'client', 'path'} for l in failures)      # no header value, no token


# ---- 12. every tool error carries a stable code -----------------------------------------------

def test_formerly_plain_errors_have_codes(fake):
    with pytest.raises(server.McpError) as error:
        search(limit=101)
    assert error.value.code == 'BAD_ARGUMENT'
    with pytest.raises(server.McpError) as error:
        search(time_field='bad*')
    assert error.value.code == 'BAD_ARGUMENT'


# ---- 10. list_indices ------------------------------------------------------------------------

def stats_result(*buckets):
    return {'aggregations': {'per_index': {'buckets': list(buckets)}}}


def bucket(key, docs, lo='2026-01-01T00:00:01.000Z', hi='2026-01-01T23:59:59.000Z', vendor=(), product=()):
    return {'key': key, 'doc_count': docs, 'min_ts': {'value_as_string': lo}, 'max_ts': {'value_as_string': hi},
            'vendor': {'buckets': [{'key': v} for v in vendor]}, 'product': {'buckets': [{'key': p} for p in product]}}


def list_detail(**kwargs):
    return asyncio.run(server.list_indices(detail=True, **kwargs))


def test_default_list_indices_is_unchanged_name_list(fake):
    assert asyncio.run(server.list_indices()) == ['logstash-arc-radware-2026.01.01', 'logstash-arc-radware-2026.01.02',
                                                  'logstash-arc-radware-all', 'logstash-other-2026.01.01', 'logstash-stream']
    assert [c[1] for c in fake.calls if not c[1].startswith('/_resolve')] == []


@pytest.fixture(autouse=True)
def isolated_sources(monkeypatch):
    """These tests describe the mechanics, not the shipped sources.json / default CEF field names."""
    monkeypatch.setattr(server, 'VENDOR_FIELD', '')
    monkeypatch.setattr(server, 'PRODUCT_FIELD', '')
    monkeypatch.setattr(server, 'SOURCES', {
        'version': 1, 'updated': 'test', 'status': 'skeleton', 'how_to_use': 'test',
        'general_known_limitations': [
            {'text': 'NAT-related fields differ per device.', 'applies_to': 'x', 'source': 'not verified'},
            {'text': 'An index can hold collector statistics events.', 'applies_to': 'all', 'source': 'test'}],
        'families': [{'family': 'arc-radware', 'index_patterns': ['logstash-arc-radware-*'], 'description': 'test', 'vendor': [], 'product': [],
                      'fields': {}, 'limitations': [], 'status': 'unverified', 'source': 'test'}]})


def test_detail_reports_docs_time_range_family_and_skips_aliases(fake):
    fake.search_result = stats_result(bucket('logstash-arc-radware-2026.01.01', 1200), bucket('logstash-other-2026.01.01', 0, lo=None, hi=None),
                                      bucket('.ds-logstash-stream-2026.01.01-000001', 5, lo='2026-01-01T00:00:00.000Z', hi='2026-01-01T01:00:00.000Z'),
                                      bucket('.ds-logstash-stream-2026.01.02-000002', 7, lo='2026-01-02T00:00:00.000Z', hi='2026-01-02T05:00:00.000Z'))
    result = list_detail()
    rows = {r['name']: r for r in result['indices']}
    assert 'logstash-arc-radware-all' not in rows and result['indices_total'] == 4
    radware = rows['logstash-arc-radware-2026.01.01']
    assert (radware['docs'], radware['family'], radware['documented']) == (1200, 'arc-radware', True)
    assert radware['min_timestamp'] == '2026-01-01T00:00:01.000Z' and radware['empty_or_no_timestamp'] is False
    assert rows['logstash-other-2026.01.01']['empty_or_no_timestamp'] is True
    stream = rows['logstash-stream']
    assert stream['docs'] == 12 and stream['min_timestamp'] == '2026-01-01T00:00:00.000Z' and stream['max_timestamp'] == '2026-01-02T05:00:00.000Z'
    body = fake.searches()[0][2]
    assert body['size'] == 0 and body['track_total_hits'] is False
    assert body['aggs']['per_index']['terms']['field'] == '_index' and set(body['aggs']['per_index']['aggs']) == {'min_ts', 'max_ts'}


def test_content_mismatch_needs_configuration_and_expectation(fake, monkeypatch):
    fake.search_result = stats_result(bucket('logstash-arc-radware-2026.01.01', 10, vendor=['ArcSight'], product=['Collector Stats']))
    row = list_detail()['indices'][0]
    assert row['content_mismatch'] is None and row['content_check'].startswith('not_configured')
    monkeypatch.setattr(server, 'VENDOR_FIELD', 'device.vendor')
    monkeypatch.setattr(server, 'PRODUCT_FIELD', 'device.product')
    server.INDEX_STATS_CACHE.clear()
    row = list_detail()['indices'][0]
    assert row['content_mismatch'] is None and row['content_check'].startswith('no_expectation')
    body = fake.searches()[-1][2]['aggs']['per_index']['aggs']
    assert body['vendor'] == {'terms': {'field': 'device.vendor', 'size': 3}}
    monkeypatch.setitem(server.SOURCES['families'][0], 'vendor', ['Radware'])
    monkeypatch.setitem(server.SOURCES['families'][0], 'product', ['DefensePro'])
    server.INDEX_STATS_CACHE.clear()
    row = list_detail()['indices'][0]
    assert row['content_mismatch'] is True and row['observed_vendor'] == ['ArcSight'] and row['observed_product'] == ['Collector Stats']
    fake.search_result = stats_result(bucket('logstash-arc-radware-2026.01.01', 10, vendor=['radware'], product=['DefensePro']))
    server.INDEX_STATS_CACHE.clear()
    assert list_detail()['indices'][0]['content_mismatch'] is False


def test_detail_paging_prefix_cache_and_bounds(fake):
    fake.search_result = stats_result()
    page = list_detail(limit=2)
    assert len(page['indices']) == 2 and page['next_offset'] == 2
    assert list_detail(offset=2, limit=2)['next_offset'] is None
    assert [r['name'] for r in list_detail(name_prefix='logstash-other')['indices']] == ['logstash-other-2026.01.01']
    calls_before = len(fake.searches())
    list_detail(limit=2)                                  # same page again: served from cache
    assert len(fake.searches()) == calls_before
    for bad in (dict(limit=0), dict(limit=51), dict(offset=-1)):
        with pytest.raises(server.McpError):
            list_detail(**bad)


# ---- 11. describe_sources --------------------------------------------------------------------

def test_describe_sources_lists_documentation_gaps_and_marks_unverified(fake):
    result = asyncio.run(server.describe_sources())
    assert [f['family'] for f in result['families']] == ['arc-radware'] and result['families'][0]['status'] == 'unverified'
    assert 'other' in result['undocumented_families'] and 'arc-radware' not in result['undocumented_families']
    texts = ' '.join(x['text'] for x in result['general_known_limitations'])
    assert 'NAT' in texts and 'collector statistics' in texts and 'not verified' in json.dumps(result['general_known_limitations'])
    assert asyncio.run(server.describe_sources(family='nothing'))['families'] == []


def test_shipped_sources_file_is_valid_and_bad_files_fail_fast(tmp_path, monkeypatch):
    assert server.load_sources()['families']
    bad = tmp_path / 'bad.json'
    bad.write_text('{"families": 3}')
    monkeypatch.setenv('ES_MCP_SOURCES_FILE', str(bad))
    with pytest.raises(ValueError):
        server.load_sources()
    monkeypatch.setenv('ES_MCP_SOURCES_FILE', str(tmp_path / 'missing.json'))
    assert server.load_sources()['families'] == []


# ---- 14. describe_authorization --------------------------------------------------------------

def test_authorization_comparison_lists_differences_both_ways(fake):
    kibana = ['logstash-arc-radware-2026.01.01', 'logstash-arc-radware-2026.01.02', 'logstash-arc-radware-all', 'logstash-other-2026.01.01',
              'logstash-stream', 'logstash-extra-2026.01.01', '.kibana']
    result = asyncio.run(server.describe_authorization(kibana_indices=kibana))
    comparison = result['comparison']
    assert comparison['only_visible_in_kibana'] == ['logstash-extra-2026.01.01'] and comparison['only_visible_to_mcp'] == []
    assert comparison['consistent'] is False and comparison['common'] == 5
    assert result['authorized_count'] == 5 and 'arc-radware' in result['families']
    same = asyncio.run(server.describe_authorization(kibana_indices=['logstash-arc-radware-2026.01.01'] + sorted(set(RESOLVE_NAMES) - {'logstash-arc-radware-2026.01.01'})))
    assert same['comparison']['consistent'] is True


RESOLVE_NAMES = ['logstash-arc-radware-2026.01.01', 'logstash-arc-radware-2026.01.02', 'logstash-arc-radware-all', 'logstash-other-2026.01.01', 'logstash-stream']


def test_authorization_without_comparison_does_not_leak_configuration(fake):
    result = asyncio.run(server.describe_authorization())
    text = json.dumps(result)
    assert result['comparison'] is None and 'logstash-*' not in text and server.ES_URL not in text


@pytest.mark.parametrize('bad', [['x'] * 2001, ['has space'], ['a/b'], [1]])
def test_authorization_input_bounds(fake, bad):
    with pytest.raises(server.McpError):
        asyncio.run(server.describe_authorization(kibana_indices=bad))


def test_schema_has_all_tools_with_documented_defaults():
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    props = tools['list_indices'].inputSchema['properties']
    assert props['detail']['default'] is False and props['limit']['default'] == 20
    assert 'kibana_indices' in tools['describe_authorization'].inputSchema['properties']
