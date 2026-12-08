"""Window-aware index expansion, audit logger isolation, MCP-protocol round trips, and the live acceptance script (against fakes)."""
import asyncio
import importlib.util
import json
import logging
from pathlib import Path

import httpx
import pytest

from test_p0 import FakeES, START, END, hits
from test_p1 import P1Fake
import server

TOKEN = 'a' * 32


def day_indices(families, days):
    names = []
    for family in families:
        for day in range(1, days + 1):
            names.append(f'logstash-{family}-2026.{1 + (day - 1) // 28:02d}.{(day - 1) % 28 + 1:02d}')
    return names


class ManyIndices(P1Fake):
    def __init__(self, names, extra_data_stream=None, **kw):
        super().__init__(**kw)
        self.names = names
        self.stream = extra_data_stream

    async def __call__(self, method, path, body=None, params=None):
        if path.startswith('/_resolve/index'):
            return {'indices': [{'name': n} for n in self.names], 'aliases': [],
                    'data_streams': [{'name': self.stream}] if self.stream else []}
        return await super().__call__(method, path, body, params)


def search(**kwargs):
    params = dict(index='logstash-*', start='2026-01-10T00:00:00Z', end='2026-01-11T00:00:00Z')
    params.update(kwargs)
    return asyncio.run(server.search_events(**params))


# ---- window-aware expansion: the 50-index limit must not block a 1-day search over a long retention ----------

def test_one_day_search_over_300_daily_indices_passes_and_reports_exclusions(monkeypatch):
    names = day_indices(['arc-radware', 'fw-a', 'fw-b'], 100)
    fake = ManyIndices(names)
    monkeypatch.setattr(server, 'es', fake)
    result = search()
    searched = fake.searches()[0][1]
    # window 01-10..01-11 (end exclusive) + 1 day margin each side = 4 days x 3 families
    assert result['meta']['indices']['searched'] == 12 and result['meta']['indices']['excluded_by_window'] == len(names) - 12
    assert searched.count(',') == 11 and '2026.01.09' in searched and '2026.01.12' in searched
    assert '2026.01.08' not in searched and '2026.01.13' not in searched


def test_seven_day_search_is_refused_only_when_still_too_many(monkeypatch):
    week = dict(start='2026-01-10T00:00:00Z', end='2026-01-17T00:00:00Z')      # 01-09..01-18 with margin = 10 days
    monkeypatch.setattr(server, 'MAX_EXPANDED_INDICES', 50)
    monkeypatch.setattr(server, 'es', ManyIndices(day_indices(['a', 'b', 'c', 'd', 'e'], 28)))
    assert search(**week)['meta']['indices']['searched'] == 50                  # 5 families x 10 days = exactly the limit
    monkeypatch.setattr(server, 'es', ManyIndices(day_indices(['a', 'b', 'c', 'd', 'e', 'f'], 28)))
    with pytest.raises(server.McpError) as error:
        search(**week)                                                          # 60 > 50
    assert error.value.code == 'TOO_BROAD' and '60 indices in this window' in str(error.value)


def test_undated_names_are_always_kept_and_monthly_names_are_parsed(monkeypatch):
    fake = ManyIndices(['logstash-old-2025.01.01', 'logstash-month-2026.01', 'logstash-month-2025.12', 'logstash-month-2026.02'], extra_data_stream='logstash-stream')
    monkeypatch.setattr(server, 'es', fake)
    result = search()
    assert result['meta']['indices']['names'] == ['logstash-month-2026.01', 'logstash-stream']
    assert result['meta']['indices']['excluded_by_window'] == 3


def test_window_with_no_dated_index_is_an_error_not_zero_hits(monkeypatch):
    fake = ManyIndices(['logstash-a-2025.01.01', 'logstash-a-2025.01.02'])
    monkeypatch.setattr(server, 'es', fake)
    with pytest.raises(server.McpError) as error:
        search()
    assert error.value.code == 'NO_INDEX_IN_WINDOW' and 'not a zero-event result' in str(error.value)
    assert not fake.searches()


def test_index_date_parsing_edges():
    from datetime import date
    assert server.index_date_range('logstash-x-2026.02.30') is None            # impossible date: treated as undated
    assert server.index_date_range('logstash-x-2026-12-31') == (date(2026, 12, 31), date(2026, 12, 31))
    assert server.index_date_range('logstash-x-2026.12') == (date(2026, 12, 1), date(2026, 12, 31))
    assert server.index_date_range('logstash-stream') is None
    assert server.index_date_range('logstash-arc-radware-20261204') == (date(2026, 12, 4), date(2026, 12, 4))    # compact form used by the real indices
    assert server.index_date_range('logstash-arc-radware-20090110') == (date(2009, 1, 10), date(2009, 1, 10))
    assert server.index_date_range('logstash-x-20261340') is None                  # impossible date: treated as undated
    assert server.index_date_range('logstash-x-000001') is None


def test_compact_date_names_are_filtered_by_window(monkeypatch):
    names = [f'logstash-{family}-202612{day:02d}' for family in ('arc-radware', 'fortigate', 'error') for day in range(1, 29)] + \
            ['logstash-arc-radware-20090110', 'logstash-arc-radware-20090111']
    fake = ManyIndices(names)
    monkeypatch.setattr(server, 'es', fake)
    result = search(start='2026-12-04T00:00:00Z', end='2026-12-05T00:00:00Z')
    assert result['meta']['indices']['searched'] == 12 and result['meta']['indices']['excluded_by_window'] == len(names) - 12
    assert '20090110' not in fake.searches()[0][1] and '20261203' in fake.searches()[0][1] and '20261206' in fake.searches()[0][1]


# ---- audit lines print once -----------------------------------------------------------------------

def test_audit_logger_does_not_propagate_to_root(monkeypatch):
    seen = []

    class Collect(logging.Handler):
        def emit(self, record):
            seen.append(record)

    root = logging.getLogger()
    handler = Collect(level=logging.INFO)
    root.addHandler(handler)
    previous = root.level
    root.setLevel(logging.INFO)
    try:
        monkeypatch.setattr(server, 'es', FakeES())
        asyncio.run(server.search_events('logstash-arc-radware-2026.01.01', START, END))
    finally:
        root.removeHandler(handler)
        root.setLevel(previous)
    assert not [r for r in seen if r.name == 'es_mcp.audit'] and server.AUDIT.propagate is False


# ---- full MCP protocol round trips (input/output validation by the SDK) ------------------------------

def asgi_app(monkeypatch):
    monkeypatch.setattr(server.mcp, '_session_manager', None)
    return server.BearerGate(server.mcp.streamable_http_app())


async def rpc(client, name, arguments, rid=1):
    response = await client.post('/mcp', headers={'Authorization': 'Bearer ' + TOKEN, 'Accept': 'application/json, text/event-stream'},
                                 json={'jsonrpc': '2.0', 'id': rid, 'method': 'tools/call', 'params': {'name': name, 'arguments': arguments}})
    assert response.status_code == 200, response.text
    return response.json()['result']


def test_protocol_round_trip_for_union_and_typeddict_parameters(monkeypatch):
    fake = P1Fake()
    fake.search_result = hits(2, total=2)
    fake.search_result['aggregations'] = {'terms_1': {'buckets': [{'key': 'drop', 'doc_count': 2}], 'sum_other_doc_count': 0, 'doc_count_error_upper_bound': 0}}
    monkeypatch.setattr(server, 'es', fake)
    app = asgi_app(monkeypatch)

    async def scenario():
        async with server.mcp.session_manager.run():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='http://localhost:8000') as client:
                names = await rpc(client, 'list_indices', {})
                assert not names.get('isError')
                detail = await rpc(client, 'list_indices', {'detail': True, 'limit': 2}, 2)
                assert not detail.get('isError'), detail
                found = await rpc(client, 'search_events', {
                    'index': 'logstash-arc-radware-2026.01.01', 'start': START, 'end': END, 'limit': 2, 'track_total_hits': 50,
                    'filters': {'event.action': ['drop', 'deny']}, 'aggs': [{'type': 'terms', 'field': 'event.action', 'size': 5}],
                    'sort': 'asc', 'max_field_length': 32}, 3)
                assert not found.get('isError'), found
                body = found.get('structuredContent') or json.loads(found['content'][0]['text'])
                assert body['meta']['returned'] == 2 and body['meta']['aggregations'][0]['sum_other_doc_count'] == 0
                bad = await rpc(client, 'search_events', {'index': 'x', 'start': START, 'end': END, 'aggs': [{'type': 'script', 'field': 'f'}]}, 4)
                assert bad['isError'] is True
                coded = await rpc(client, 'search_events', {'index': 'secret', 'start': START, 'end': END}, 5)
                assert coded['isError'] and '[INDEX_NOT_AUTHORIZED]' in coded['content'][0]['text']
    asyncio.run(scenario())
    sent = fake.searches()[-1][2]
    assert sent['aggs'] == {'terms_1': {'terms': {'field': 'event.action', 'size': 5}}} and sent['track_total_hits'] == 50


# ---- the live acceptance script, exercised against the fake server -----------------------------------

def load_live_check():
    spec = importlib.util.spec_from_file_location('live_check', Path(__file__).resolve().parent.parent / 'acceptance' / 'live_check.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_live_check_script_runs_through_the_mcp_endpoint(monkeypatch):
    fake = P1Fake()
    fake.search_result = hits(3, total=3)
    for i, h in enumerate(fake.search_result['hits']['hits']):
        h['_source'] = {'@timestamp': f'2026-01-01T0{i}:00:00Z'}
    monkeypatch.setattr(server, 'es', fake)
    app = asgi_app(monkeypatch)
    live = load_live_check()
    args = live.parser().parse_args(['--url', 'http://localhost:8000/mcp', '--ip', '192.0.2.10', '--start', START, '--end', END, '--kibana-count', '3',
                                     '--text-field', 'message', '--text-word', 'refused', '--keyword-field', 'event.action', '--keyword-value', 'drop',
                                     '--index', 'logstash-arc-radware-2026.01.01', '--week-start', '2026-01-01T00:00:00Z', '--week-end', '2026-01-08T00:00:00Z'])
    args.index_exact = args.index

    async def scenario():
        async with server.mcp.session_manager.run():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app)) as client:
                return await live.run(args, client, TOKEN)
    rows = asyncio.run(scenario())
    table = live.render(rows)
    by_name = {(n, name.split(' (')[0]): status for n, name, status, _ in rows}
    assert not [r for r in rows if r[2] == 'FAIL'], table
    assert by_name[(1, 'KQL count vs Kibana')] == 'PASS' and by_name[(4, 'sort asc gives the earliest event')] == 'PASS'
    assert any(r[0] == 7 and r[2] == 'PASS' for r in rows) and any(r[0] == 6 and r[2] == 'PASS' for r in rows)
    assert TOKEN not in table and 'KQL count vs Kibana (query: 192.0.2.10)' in table      # bare IP, exactly as typed in Kibana
    assert fake.searches()[0][2]['query']['bool']['filter'][1] == {'kql': {'query': '192.0.2.10'}}


def test_default_limits_let_a_week_over_every_family_through(monkeypatch):
    families = ['arc-arcsight', 'arc-vendor-b', 'arc-cisco', 'arc-fortinet', 'arc-microsoft', 'arc-radware', 'arc-trendmicro',
                'arc-unix', 'arc-vmware', 'cloudflare', 'error', 'fortigate']
    names = [f'logstash-{f}-202612{day:02d}' for f in families for day in range(1, 29)]
    fake = ManyIndices(names)
    monkeypatch.setattr(server, 'es', fake)
    result = search(start='2026-12-02T00:00:00Z', end='2026-12-09T00:00:00Z')            # 7 days + 1 day margin each side
    assert result['meta']['indices']['searched'] == 120                                  # 10 days (12/01..12/10 incl. margin) x 12 families
    assert len(fake.searches()[0][1].encode()) < 4096 - 40                              # request line stays under ES's default limit


def test_shipped_defaults_follow_cef_and_ship_a_valid_example_sources_file():
    assert (server.VENDOR_FIELD, server.PRODUCT_FIELD) == ('deviceVendor', 'deviceProduct')
    sources = server.load_sources()
    assert sources['general_known_limitations'] and sources['families']
    for family in sources['families']:
        assert family['family'] and family['index_patterns'] and family['vendor'] and family['product']


# ---- zero hits from indices that have documents but no time field must not read as "nothing happened" ---------------

def test_zero_hits_on_indices_without_a_time_field_warn_with_the_document_count(monkeypatch):
    from test_p1 import CAPS
    fake = P1Fake(caps={k: v for k, v in CAPS.items() if k != '@timestamp'}, count=234754)
    monkeypatch.setattr(server, 'es', fake)
    server.FIELD_CAPS_CACHE.clear()
    result = search(index='logstash-arc-radware-2026.01.01', start=START, end=END)
    meta = result['meta']
    assert meta['total']['value'] == 0 and meta['time_field_unmapped'] is True and meta['documents_without_time_field'] == 234754
    assert 'does NOT mean nothing happened' in meta['warning'] and 'note' in meta


def test_zero_hits_with_a_mapped_time_field_get_no_extra_warning(monkeypatch):
    fake = P1Fake()
    monkeypatch.setattr(server, 'es', fake)
    server.FIELD_CAPS_CACHE.clear()
    meta = search(index='logstash-arc-radware-2026.01.01', start=START, end=END)['meta']
    assert 'warning' not in meta and 'time_field_unmapped' not in meta and 'note' in meta
