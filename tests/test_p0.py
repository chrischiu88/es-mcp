"""P0 features: KQL query, wildcard indices, exact totals, 7-day window + cursor, sort. Offline (fake ES)."""
import asyncio
import json
import os
import time
from datetime import timedelta

import httpx
import pytest

os.environ.update(ES_URL='https://es.invalid:9200', ES_API_KEY='synthetic-key', MCP_TOKEN='a' * 32,
                  ES_INDEX_PATTERNS='logstash-*')
import server

START, END = '2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z'
RESOLVE = {
    'indices': [{'name': 'logstash-arc-radware-2026.01.01'}, {'name': 'logstash-arc-radware-2026.01.02'},
                {'name': 'logstash-other-2026.01.01'}, {'name': '.ds-hidden-000001'}],
    'aliases': [{'name': 'logstash-arc-radware-all', 'indices': ['logstash-arc-radware-2026.01.01', 'logstash-arc-radware-2026.01.02']}],
    'data_streams': [{'name': 'logstash-stream'}],
}


class FakeES:
    def __init__(self, search=None, count=1000, pit_id='pit-1'):
        self.calls = []
        self.search_result = search or {'timed_out': False, '_shards': {'total': 2, 'failed': 0},
                                        'hits': {'total': {'value': 0, 'relation': 'eq'}, 'hits': []}}
        self.count = count
        self.pit_id = pit_id

    async def __call__(self, method, path, body=None, params=None):
        self.calls.append((method, path, body, params))
        if path.startswith('/_resolve/index'):
            return RESOLVE
        if path.endswith('/_count'):
            return {'count': self.count}
        if path.endswith('/_field_caps'):
            return {'indices': []}      # no field info: field verification is skipped
        if path.endswith('/_pit') and method == 'POST':
            return {'id': self.pit_id}
        if path == '/_pit' and method == 'DELETE':
            return {'succeeded': True}
        if path.endswith('/_search'):
            return self.search_result
        raise AssertionError(f'unexpected {method} {path}')

    def searches(self):
        return [c for c in self.calls if c[1].endswith('/_search')]

    def paths(self):
        return [(c[0], c[1]) for c in self.calls]


@pytest.fixture
def fake(monkeypatch):
    server.CURSORS.clear()
    f = FakeES()
    monkeypatch.setattr(server, 'es', f)
    return f


def run(**kwargs):
    params = dict(index='logstash-arc-radware-2026.01.01', start=START, end=END)
    params.update(kwargs)
    return asyncio.run(server.search_events(**params))


def hits(n, total=None, relation='eq', **extra):
    docs = [{'_id': str(i), '_source': {'n': i}, 'sort': [1000 + i, i]} for i in range(n)]
    result = {'timed_out': False, '_shards': {'total': 2, 'failed': 0},
              'hits': {'total': {'value': n if total is None else total, 'relation': relation}, 'hits': docs}}
    result.update(extra)
    return result


# ---- 1. KQL query --------------------------------------------------------------------------

def test_kql_clause_is_added_after_filters_and_is_the_only_query_language(fake):
    run(filters={'source.ip': '192.0.2.1'}, query='message:"drop" and not dest.port:443')
    clauses = fake.searches()[0][2]['query']['bool']['filter']
    assert clauses[1] == {'term': {'source.ip': '192.0.2.1'}}
    assert clauses[2] == {'kql': {'query': 'message:"drop" and not dest.port:443'}}
    body = fake.searches()[0][2]
    assert 'script' not in str(body) and 'script_fields' not in body


@pytest.mark.parametrize('text', ['*abc', 'field:*abc', '?abc', '(a or *b)', '*.example.com', 'x: 1 and *y'])
def test_kql_rejects_leading_wildcards(fake, text):
    with pytest.raises(server.McpError) as error:
        run(query=text)
    assert error.value.code == 'BAD_QUERY'
    assert not fake.calls


@pytest.mark.parametrize('text', ['*', 'field:*', 'not field:*', 'abc*', 'a*c', '"*abc"', r'\*abc', 'ip: 10.0.0.0/8',
                                  'message:"leading *star inside quotes"'])
def test_kql_accepts_safe_forms(text):
    assert server.check_kql(text) == text


@pytest.mark.parametrize('text', ['', '   ', 'a' * 1025, 'a\x00b', '"open quote', '(' * 11 + 'a' + ')' * 11, 'a* b* c* d* e* f*'])
def test_kql_rejects_bad_shapes(text):
    with pytest.raises(server.McpError) as error:
        server.check_kql(text)
    assert error.value.code == 'BAD_QUERY'


def test_query_can_be_disabled(fake, monkeypatch):
    monkeypatch.setattr(server, 'DISABLED', {'query'})
    with pytest.raises(server.McpError) as error:
        run(query='a:b')
    assert error.value.code == 'FEATURE_DISABLED'
    assert not fake.calls


# ---- 2. wildcard indices -------------------------------------------------------------------

def test_wildcard_expands_server_side_against_authorized_list_only(fake):
    result = run(index='logstash-arc-radware-*')
    search = fake.searches()[0]
    # aliases, hidden indices and other families are left out; the pattern is never sent to ES.
    assert search[1] == '/logstash-arc-radware-2026.01.01,logstash-arc-radware-2026.01.02/_search'
    assert '*' not in search[1]
    assert result['meta']['indices']['searched'] == 2


def test_wildcard_with_no_match_is_an_error_not_zero_hits(fake):
    with pytest.raises(server.McpError) as error:
        run(index='secret-*')
    assert error.value.code == 'NO_MATCHING_INDEX'
    assert not fake.searches()


@pytest.mark.parametrize('pattern', ['*', '**', '.ds-*', 'LOGSTASH-*', 'logstash-*,secret', '../*', '-*'])
def test_bad_wildcard_patterns_rejected(fake, pattern):
    with pytest.raises(ValueError):
        run(index=pattern)
    assert not fake.searches()


def test_wildcard_limit_on_expanded_indices(fake, monkeypatch):
    monkeypatch.setattr(server, 'MAX_EXPANDED_INDICES', 1)
    with pytest.raises(server.McpError) as error:
        run(index='logstash-arc-radware-*')
    assert error.value.code == 'TOO_BROAD'
    assert not fake.searches()


def test_wildcard_can_be_disabled(fake, monkeypatch):
    monkeypatch.setattr(server, 'DISABLED', {'wildcard'})
    with pytest.raises(server.McpError) as error:
        run(index='logstash-arc-radware-*')
    assert error.value.code == 'FEATURE_DISABLED'


def test_exact_unauthorized_index_still_refused_with_code(fake):
    with pytest.raises(server.McpError) as error:
        run(index='secret-index')
    assert error.value.code == 'INDEX_NOT_AUTHORIZED'
    assert not fake.searches()


# ---- 3. exact total ------------------------------------------------------------------------

def test_total_hits_defaults_to_server_cap_and_reports_relation(fake):
    fake.search_result = hits(10, total=100000, relation='gte')
    result = run()
    assert fake.searches()[0][2]['track_total_hits'] == server.MAX_TOTAL_HITS == 100000
    assert result['meta']['total'] == {'value': 100000, 'relation': 'gte', 'cap': 100000, 'exceeds_cap': True}
    assert result['meta']['truncated'] is True


def test_total_hits_integer_is_clamped_and_false_disables(fake):
    run(track_total_hits=500)
    assert fake.searches()[-1][2]['track_total_hits'] == 500
    run(track_total_hits=10**9)
    assert fake.searches()[-1][2]['track_total_hits'] == server.MAX_TOTAL_HITS
    run(track_total_hits=False)
    assert fake.searches()[-1][2]['track_total_hits'] is False
    for bad in (0, -5):
        with pytest.raises(server.McpError):
            run(track_total_hits=bad)


def test_exact_total_value_is_reported_when_under_cap(fake):
    fake.search_result = hits(10, total=37)
    meta = run()['meta']
    assert meta['total'] == {'value': 37, 'relation': 'eq', 'cap': 100000, 'exceeds_cap': False}
    assert meta['truncated'] is True and meta['returned'] == 10


def test_everything_returned_is_not_truncated(fake):
    fake.search_result = hits(3, total=3)
    assert run()['meta']['truncated'] is False


# ---- 4. long window + cursor ---------------------------------------------------------------

def test_seven_day_window_accepted_eight_rejected(fake):
    run(start='2026-01-01T00:00:00Z', end='2026-01-08T00:00:00Z')
    with pytest.raises(server.McpError) as error:
        run(start='2026-01-01T00:00:00Z', end='2026-01-08T00:00:01Z')
    assert error.value.code == 'BAD_WINDOW'


def test_scan_precheck_is_off_by_default_so_big_ranges_are_never_refused_for_size(fake):
    assert server.MAX_SCAN_DOCS == 0
    fake.count = 10**12
    run(index='logstash-arc-radware-*', start='2026-01-01T00:00:00Z', end='2026-01-08T00:00:00Z')
    assert not [c for c in fake.calls if c[1].endswith('/_count')] and fake.searches()


def test_optional_scan_limit_does_a_cheap_count_and_refuses_oversized_scans(fake, monkeypatch):
    fake.search_result = hits(1)                # a zero-hit answer adds one time-field check; these tests are about the normal path
    monkeypatch.setattr(server, 'MAX_SCAN_DOCS', 50_000_000)
    run(start='2026-01-01T00:00:00Z', end='2026-01-04T00:00:00Z')
    assert fake.calls[-2][1].endswith('/_count') and fake.calls[-1][1].endswith('/_search')
    fake.calls.clear()
    fake.count = server.MAX_SCAN_DOCS + 1
    with pytest.raises(server.McpError) as error:
        run(start='2026-01-01T00:00:00Z', end='2026-01-04T00:00:00Z')
    assert error.value.code == 'TOO_BROAD' and 'not a zero-event result' in str(error.value)
    assert not fake.searches()


def test_search_timeout_is_generous_and_stays_below_the_http_timeout(fake):
    run()
    assert fake.searches()[0][2]['timeout'] == f'{server.SEARCH_TIMEOUT_SECONDS}s' == '60s'
    assert server.HTTP_TIMEOUT > server.SEARCH_TIMEOUT_SECONDS


def test_default_single_index_24h_makes_no_extra_requests(fake):
    fake.search_result = hits(1)                # a zero-hit answer adds one time-field check; these tests are about the normal path
    run()
    assert [c[1] for c in fake.calls if not c[1].startswith('/_resolve')] == ['/logstash-arc-radware-2026.01.01/_search']


def test_long_window_can_be_disabled(fake, monkeypatch):
    monkeypatch.setattr(server, 'DISABLED', {'long_window'})
    monkeypatch.setattr(server, 'MAX_WINDOW', timedelta(hours=24))
    with pytest.raises(server.McpError):
        run(start='2026-01-01T00:00:00Z', end='2026-01-03T00:00:00Z')


def test_paginate_walks_pages_with_pit_and_closes_it(fake):
    fake.search_result = hits(2, total=3)
    first = run(limit=2, paginate=True)
    assert ('POST', '/logstash-arc-radware-2026.01.01/_pit') in fake.paths()
    body = fake.searches()[0][2]
    assert fake.searches()[0][1] == '/_search' and body['pit']['id'] == 'pit-1'
    cursor = first['meta']['next_cursor']
    assert first['meta']['truncated'] is True and cursor
    # page 2: one event left -> last page, PIT closed, no new cursor
    fake.search_result = hits(1, pit_id='pit-2')
    del fake.search_result['hits']['total']
    second = run(limit=2, paginate=True, cursor=cursor)
    body = fake.searches()[1][2]
    assert body['search_after'] == [1001, 1] and body['pit']['id'] == 'pit-1' and body['track_total_hits'] is False
    assert second['meta']['offset'] == 2 and second['meta']['returned'] == 1
    assert second['meta']['total']['value'] == 3 and second['meta']['truncated'] is False
    assert 'next_cursor' not in second['meta']
    assert ('DELETE', '/_pit') in fake.paths()


def test_cursor_is_an_opaque_handle_that_hides_the_pit(fake):
    fake.search_result = hits(2, total=9)
    first = run(limit=2, paginate=True)
    cursor = first['meta']['next_cursor']
    assert 'pit-1' not in json.dumps(first) and 'pit-1' not in cursor
    assert len(cursor) < 64 and cursor in server.CURSORS


def test_unknown_or_tampered_cursor_is_refused_without_calling_es(fake):
    fake.search_result = hits(2, total=9)
    cursor = run(limit=2, paginate=True)['meta']['next_cursor']
    fake.calls.clear()
    for bad in (cursor[:-1] + ('A' if cursor[-1] != 'A' else 'B'), 'garbage', 'x' * 200, '', 'pit-1'):
        with pytest.raises(server.McpError) as error:
            run(cursor=bad)
        assert error.value.code == 'BAD_CURSOR'
    assert not fake.searches()


def test_cursor_is_bound_to_the_search_that_created_it(fake):
    fake.search_result = hits(2, total=9)
    cursor = run(limit=2, paginate=True)['meta']['next_cursor']
    fake.calls.clear()
    for changed in (dict(filters={'source.ip': '192.0.2.9'}), dict(query='a:b'), dict(sort='asc'), dict(index='logstash-arc-radware-*')):
        with pytest.raises(server.McpError) as error:
            run(cursor=cursor, **changed)
        assert error.value.code == 'CURSOR_MISMATCH'
    assert not fake.searches()
    run(limit=2, cursor=cursor)      # the identical search still works afterwards


def test_cursor_is_single_use(fake):
    fake.search_result = hits(2, total=9)
    first = run(limit=2, paginate=True)['meta']['next_cursor']
    second = run(limit=2, cursor=first)['meta']['next_cursor']
    assert second != first
    with pytest.raises(server.McpError) as error:
        run(limit=2, cursor=first)
    assert error.value.code == 'BAD_CURSOR'
    assert len(server.CURSORS) == 1


def test_open_cursors_are_capped_and_the_oldest_pit_is_closed(fake, monkeypatch):
    monkeypatch.setattr(server, 'MAX_OPEN_CURSORS', 2)
    fake.search_result = hits(2, total=9)
    handles = []
    for n in range(3):
        fake.pit_id = f'pit-{n}'
        handles.append(run(limit=2, paginate=True)['meta']['next_cursor'])
    assert len(server.CURSORS) == 2 and handles[0] not in server.CURSORS
    assert [c[2] for c in fake.calls if c[0] == 'DELETE'] == [{'id': 'pit-0'}]
    with pytest.raises(server.McpError) as error:
        run(limit=2, cursor=handles[0])
    assert error.value.code == 'BAD_CURSOR'


def test_expired_cursor_is_refused(fake, monkeypatch):
    fake.search_result = hits(2, total=9)
    cursor = run(limit=2, paginate=True)['meta']['next_cursor']
    now = time.time()
    monkeypatch.setattr(server.time, 'time', lambda: now + 10_000)
    with pytest.raises(server.McpError) as error:
        run(limit=2, cursor=cursor)
    assert error.value.code == 'CURSOR_EXPIRED'


def test_failed_first_page_closes_the_pit(monkeypatch):
    f = FakeES()
    original = f.__call__

    async def failing(method, path, body=None, params=None):
        if path == '/_search':
            f.calls.append((method, path, body, params))
            raise server.McpError('TIMEOUT', 'x')
        return await original(method, path, body, params)

    monkeypatch.setattr(server, 'es', failing)
    with pytest.raises(server.McpError):
        run(paginate=True)
    assert ('DELETE', '/_pit') in [(c[0], c[1]) for c in f.calls]


def test_cursor_feature_can_be_disabled(fake, monkeypatch):
    monkeypatch.setattr(server, 'DISABLED', {'cursor'})
    with pytest.raises(server.McpError) as error:
        run(paginate=True)
    assert error.value.code == 'FEATURE_DISABLED'


# ---- 5. sort -------------------------------------------------------------------------------

@pytest.mark.parametrize('order', ['asc', 'desc'])
def test_sort_order_and_unmapped_type(fake, order):
    run(sort=order)
    assert fake.searches()[0][2]['sort'] == [{'@timestamp': {'order': order, 'unmapped_type': 'date'}}]


def test_default_sort_is_newest_first(fake):
    run()
    assert fake.searches()[0][2]['sort'][0]['@timestamp']['order'] == 'desc'


# ---- truncation / partial must never look like "0 events" -----------------------------------

def test_partial_result_is_flagged_and_never_reads_as_absence(fake):
    fake.search_result = {'timed_out': True, '_shards': {'total': 4, 'failed': 1},
                          'hits': {'total': {'value': 0, 'relation': 'eq'}, 'hits': []}}
    meta = run()['meta']
    assert meta['partial'] is True and 'NOT proven' in meta['warning']


def test_zero_hits_carries_a_scope_note(fake):
    meta = run()['meta']
    assert meta['returned'] == 0 and meta['partial'] is False and 'get_mapping' in meta['note']


def test_fake_without_totals_does_not_crash(monkeypatch):
    async def bare(*args, **kwargs):
        return {'hits': {}, 'timed_out': False}
    monkeypatch.setattr(server, 'checked', lambda i: _async(i))
    monkeypatch.setattr(server, 'es', bare)
    assert asyncio.run(server.search_events('siem-x', START, END))['meta']['total'] is None


async def _async(value):
    return value


# ---- error classification ------------------------------------------------------------------

REAL_CLIENT = httpx.AsyncClient


class BytesStream(httpx.AsyncByteStream):
    def __init__(self, data):
        self.data = data

    async def __aiter__(self):
        yield self.data


def mock_es(monkeypatch, status=200, body=b'{}', raises=None, headers=None):
    def handler(request):
        if raises:
            raise raises
        return httpx.Response(status, stream=BytesStream(body), headers=headers)

    monkeypatch.setattr(server.httpx, 'AsyncClient', lambda **kw: REAL_CLIENT(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.delenv('ES_CA_CERT', raising=False)


@pytest.mark.parametrize('status', [401, 403])
def test_upstream_auth_is_distinct_and_flagged_as_server_side(monkeypatch, status):
    mock_es(monkeypatch, status, b'{"error":"secret detail"}')
    with pytest.raises(server.McpError) as error:
        asyncio.run(server.es('GET', '/x'))
    assert error.value.code == 'UPSTREAM_AUTH' and 'server-side' in str(error.value)
    assert 'secret detail' not in str(error.value) and server.ES_KEY not in str(error.value)


@pytest.mark.parametrize('body,code', [
    (b'{"error":{"type":"x","root_cause":[{"type":"parsing_exception","reason":"unknown query [kql]"}]},"status":400}', 'KQL_UNSUPPORTED'),
    (b'{"error":{"type":"search_phase_execution_exception","root_cause":[{"type":"too_many_clauses","reason":"max_clause_count"}]}}', 'QUERY_TOO_BROAD'),
    (b'{"error":{"type":"search_context_missing_exception","reason":"No search context found"}}', 'CURSOR_EXPIRED'),
    (b'{"error":{"type":"index_not_found_exception","reason":"no such index"}}', 'INDEX_NOT_FOUND'),
    (b'{"error":{"type":"query_shard_exception","reason":"Failed to parse query"}}', 'QUERY_SYNTAX'),
    (b'not json at all', 'ES_BAD_REQUEST'),
])
def test_es_400_errors_are_classified(monkeypatch, body, code):
    mock_es(monkeypatch, 400, body)
    with pytest.raises(server.McpError) as error:
        asyncio.run(server.es('POST', '/x/_search', {}))
    assert error.value.code == code


def test_timeouts_and_network_failures_are_distinct(monkeypatch):
    mock_es(monkeypatch, raises=httpx.ReadTimeout('slow'))
    with pytest.raises(server.McpError) as error:
        asyncio.run(server.es('GET', '/x'))
    assert error.value.code == 'TIMEOUT'
    mock_es(monkeypatch, raises=httpx.ConnectError('https://es.invalid:9200 refused'))
    with pytest.raises(server.McpError) as error:
        asyncio.run(server.es('GET', '/x'))
    assert error.value.code == 'UPSTREAM_UNREACHABLE' and 'es.invalid' not in str(error.value)


def test_server_errors_do_not_leak_body(monkeypatch):
    mock_es(monkeypatch, 503, b'internal stack trace')
    with pytest.raises(server.McpError) as error:
        asyncio.run(server.es('GET', '/x'))
    assert error.value.code == 'UPSTREAM_ERROR' and 'stack trace' not in str(error.value)


# ---- MCP schema ---------------------------------------------------------------------------

def test_search_events_schema_exposes_new_parameters_with_defaults():
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    assert set(tools) == {'list_indices', 'get_mapping', 'search_events', 'describe_sources', 'describe_authorization'}
    schema = tools['search_events'].inputSchema
    props = schema['properties']
    assert {'query', 'sort', 'track_total_hits', 'paginate', 'cursor'} <= set(props)
    assert props['sort']['enum'] == ['asc', 'desc'] and props['sort']['default'] == 'desc'
    assert props['track_total_hits']['default'] is True
    assert props['paginate']['default'] is False
    assert props['cursor']['default'] is None
    assert set(schema['required']) == {'index', 'start', 'end'}
