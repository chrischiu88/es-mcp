"""Fixes from the independent security and correctness review (2026-12-05). Each test reproduces a case the reviewers found. Offline."""
import asyncio
import json
import logging
import os
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from test_p0 import FakeES, START, END, hits
from test_p1 import P1Fake, CAPS
from test_p2 import stats_result, bucket, list_detail
from test_regressions import ResponseStream, mock_es
import server


def run(**kwargs):
    params = dict(index='logstash-arc-radware-2026.01.01', start=START, end=END)
    params.update(kwargs)
    return asyncio.run(server.search_events(**params))


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    server.CURSORS.clear()
    server.FIELD_CAPS_CACHE.clear()
    server.INDEX_STATS_CACHE.clear()
    monkeypatch.setattr(server, 'VENDOR_FIELD', '')
    monkeypatch.setattr(server, 'PRODUCT_FIELD', '')


@pytest.fixture
def fake(monkeypatch):
    f = P1Fake(caps=dict(CAPS, deviceReceiptTime={'date': {'type': 'date'}}))
    monkeypatch.setattr(server, 'es', f)
    return f


# ---- Sec#1: an alias is authorized only if every target is -----------------------------------------------------------

class AliasFake(FakeES):
    async def __call__(self, method, path, body=None, params=None):
        if path.startswith('/_resolve/index'):
            return {'indices': [{'name': 'logstash-a-2026.01.01'}], 'data_streams': [], 'aliases': [
                {'name': 'logstash-good', 'indices': ['logstash-a-2026.01.01']},
                {'name': 'logstash-leaky', 'indices': ['logstash-a-2026.01.01', 'secret-1']},
                {'name': 'logstash-hidden', 'indices': ['.kibana_1']},
                {'name': 'logstash-unknown'}, {'name': 'logstash-empty', 'indices': []}]}
        return await super().__call__(method, path, body, params)


def test_alias_pointing_outside_the_authorized_prefixes_is_not_authorized(monkeypatch):
    monkeypatch.setattr(server, 'es', AliasFake())
    assert asyncio.run(server.indices()) == ['logstash-a-2026.01.01', 'logstash-good']
    for bad in ('logstash-leaky', 'logstash-hidden', 'logstash-unknown', 'logstash-empty'):
        with pytest.raises(server.McpError) as error:
            asyncio.run(server.checked(bad))
        assert error.value.code == 'INDEX_NOT_AUTHORIZED'
    assert asyncio.run(server.describe_authorization())['authorized_count'] == 2


# ---- CR#7: date suffix parsing ------------------------------------------------------------------------------------------

def test_hourly_and_counter_suffixes_are_not_dates():
    assert server.index_date_range('logs-2026010113') is None
    assert server.index_date_range('logs-00010105') is None
    assert server.index_date_range('logs-19990105') is None
    assert [server.index_date_range(n)[0].isoformat() for n in ('logs-20260105', 'logs-2026.01.05', 'logs-2026-01-05')] == ['2026-01-05'] * 3
    assert server.index_date_range('logs-2026.01')[1].isoformat() == '2026-01-31' and server.index_date_range('logs-2026.13') is None


# ---- CR#1: mixed index sets, failed checks ------------------------------------------------------------------------------

class MixedFake(P1Fake):
    def __init__(self, unmapped, fail=False, **kw):
        super().__init__(**kw)
        self.unmapped, self.fail = unmapped, fail

    async def __call__(self, method, path, body=None, params=None):
        if path.endswith('/_field_caps') and params['include_unmapped'] == 'true':
            self.calls.append((method, path, body, params))
            if self.fail:
                raise server.McpError('TIMEOUT', 'x')
            return {'indices': ['logstash-arc-radware-2026.01.01', 'logstash-other-2026.01.01', 'logstash-stream'],
                    'fields': {'@timestamp': {'date': {'type': 'date'}, 'unmapped': {'type': 'unmapped', 'indices': self.unmapped}}}}
        return await super().__call__(method, path, body, params)


def test_zero_hits_over_a_mixed_set_names_the_indices_without_the_time_field(monkeypatch):
    fake = MixedFake(['logstash-other-2026.01.01'], count=777)
    monkeypatch.setattr(server, 'es', fake)
    meta = run(index='logstash-*')['meta']
    assert meta['time_field_unmapped'] is True and meta['unmapped_indices'] == ['logstash-other-2026.01.01'] and meta['documents_without_time_field'] == 777
    assert '1 of the' in meta['warning'] and 'does NOT mean nothing happened' in meta['warning']
    assert [c[1] for c in fake.calls if c[1].endswith('/_count')] == ['/logstash-other-2026.01.01/_count']


def test_failed_time_field_check_is_reported_not_swallowed(monkeypatch):
    monkeypatch.setattr(server, 'es', MixedFake([], fail=True))
    meta = run(index='logstash-*')['meta']
    assert meta['time_field_check'] == 'failed' and 'NOT proof' in meta['warning'] and 'TIMEOUT' in meta['warning']


# ---- CR#2: incomplete statistics are never cached nor shown as empty indices ------------------------------------------

def test_partial_statistics_are_marked_unknown_and_not_cached(fake):
    fake.search_result = dict(stats_result(bucket('logstash-arc-radware-2026.01.01', 5)), timed_out=True)
    page = list_detail()
    rows = {r['name']: r for r in page['indices']}
    assert page['partial'] is True and 'incomplete' in page['warning'] and page['untrusted_names'] is True
    assert rows['logstash-arc-radware-2026.01.01']['docs'] == 5 and 'stats_unknown' not in rows['logstash-arc-radware-2026.01.01']
    assert rows['logstash-other-2026.01.01']['stats_unknown'] is True and rows['logstash-other-2026.01.01']['docs'] is None
    fake.search_result = stats_result(bucket('logstash-arc-radware-2026.01.01', 5), bucket('logstash-other-2026.01.01', 9))
    again = list_detail()
    assert again['partial'] is False and {r['name']: r['docs'] for r in again['indices']}['logstash-other-2026.01.01'] == 9


def test_data_stream_backing_indices_are_attributed_exactly(fake):
    fake.search_result = stats_result(bucket('.ds-logstash-stream-2026.01.01-000001', 5), bucket('.ds-logstash-stream-prod-2026.01.01-000001', 7))
    rows = {r['name']: r for r in list_detail()['indices']}
    assert rows['logstash-stream']['docs'] == 5      # the "-prod" stream is not a prefix match any more


# ---- CR#3: a custom time field is not pruned by the date in the index name, and must be a date ------------------------

def test_custom_time_field_skips_name_pruning_and_is_type_checked(monkeypatch, fake):
    monkeypatch.setattr(server, 'es', fake)
    meta = run(index='logstash-arc-radware-*', time_field='deviceReceiptTime', start='2026-03-01T00:00:00Z', end='2026-03-02T00:00:00Z')['meta']
    assert meta['indices']['excluded_by_window'] == 0 and meta['indices']['searched'] == 2      # a name-date window would have dropped both
    with pytest.raises(server.McpError) as dated:
        run(index='logstash-arc-radware-*', start='2026-03-01T00:00:00Z', end='2026-03-02T00:00:00Z')
    assert dated.value.code == 'NO_INDEX_IN_WINDOW'                  # the same window on @timestamp does prune by name
    with pytest.raises(server.McpError) as error:
        run(time_field='event.action')
    assert error.value.code == 'BAD_ARGUMENT' and 'date field' in str(error.value)


# ---- CR#4: partial answers -----------------------------------------------------------------------------------------------

def test_partial_total_is_a_lower_bound_and_truncation_unknown(fake):
    fake.search_result = {'timed_out': True, '_shards': {'total': 4, 'successful': 3, 'failed': 1, 'failures': [{'index': '.ds-secret-1', 'node': 'n1', 'reason': {'type': 'x'}}]},
                          'hits': {'total': {'value': 3, 'relation': 'eq'}, 'hits': hits(3)['hits']['hits']},
                          'aggregations': {'t': {'buckets': [{'key': 'a', 'doc_count': 3}], 'sum_other_doc_count': 0}}}
    result = run(limit=3)
    meta = result['meta']
    assert meta['total']['relation'] == 'gte' and meta['total']['is_lower_bound'] is True and meta['truncated'] is None
    assert meta['aggregations'][0]['partial'] is True and 'lower bounds' in meta['warning']
    assert result['shards'] == {'total': 4, 'successful': 3, 'failed': 1} and 'secret' not in json.dumps(result)


# ---- CR#5/#6, Sec#5: cursors ---------------------------------------------------------------------------------------------

class YieldingFake(P1Fake):
    async def __call__(self, method, path, body=None, params=None):
        await asyncio.sleep(0)
        return await super().__call__(method, path, body, params)


def test_a_cursor_cannot_be_used_twice_at_the_same_time(monkeypatch):
    fake = YieldingFake()
    monkeypatch.setattr(server, 'es', fake)
    fake.search_result = hits(2, total=9)
    cursor = run(limit=2, paginate=True)['meta']['next_cursor']

    async def both():
        call = server.search_events(index='logstash-arc-radware-2026.01.01', start=START, end=END, limit=2, cursor=cursor)
        return await asyncio.gather(call, server.search_events(index='logstash-arc-radware-2026.01.01', start=START, end=END, limit=2, cursor=cursor),
                                    return_exceptions=True)
    outcomes = asyncio.run(both())
    assert sorted(type(o).__name__ for o in outcomes) == ['McpError', 'dict']
    assert [o.code for o in outcomes if isinstance(o, server.McpError)] == ['BAD_CURSOR']


class FlakyFake(P1Fake):
    fail_pages = False

    async def __call__(self, method, path, body=None, params=None):
        if self.fail_pages and path == '/_search':
            self.calls.append((method, path, body, params))
            raise server.McpError('TIMEOUT', 'slow')
        return await super().__call__(method, path, body, params)


def test_incomplete_or_failed_later_page_keeps_the_cursor_and_the_pit(monkeypatch):
    fake = FlakyFake()
    monkeypatch.setattr(server, 'es', fake)
    fake.search_result = hits(2, total=9)
    cursor = run(limit=2, paginate=True)['meta']['next_cursor']
    fake.search_result = {'timed_out': True, '_shards': {'total': 2, 'failed': 1}, 'hits': {'hits': hits(1)['hits']['hits']}}
    second = run(limit=2, cursor=cursor)['meta']
    assert second['next_cursor'] == cursor and cursor in server.CURSORS and 'repeat the same call' in second['warning']
    assert ('DELETE', '/_pit') not in fake.paths()
    fake.fail_pages = True
    with pytest.raises(server.McpError) as error:
        run(limit=2, cursor=cursor)
    assert error.value.code == 'TIMEOUT' and cursor in server.CURSORS and ('DELETE', '/_pit') not in fake.paths()


def test_scope_mismatch_does_not_burn_the_cursor(fake):
    fake.search_result = hits(2, total=9)
    cursor = run(limit=2, paginate=True)['meta']['next_cursor']
    with pytest.raises(server.McpError) as error:
        run(limit=2, cursor=cursor, sort='asc')
    assert error.value.code == 'CURSOR_MISMATCH' and cursor in server.CURSORS


# ---- CR#10/#11/#13, Sec#3 ------------------------------------------------------------------------------------------------

def test_keyword_filters_carry_the_ignore_above_warning(fake):
    note = run(filters={'message.keyword': 'x'})['meta']['keyword_note']
    assert 'ignore_above' in note and 'message.keyword' in note
    assert 'keyword_note' not in run(filters={'event.action': 'x'})['meta']
    with pytest.raises(server.McpError) as error:
        run(filters={'message': 'x'})
    assert 'ignore_above' in str(error.value)


def test_word_matching_on_a_keyword_only_field_is_refused(fake):
    with pytest.raises(server.McpError) as error:
        run(text_match={'event.action': 'login failed'})
    assert error.value.code == 'FIELD_NOT_TEXT'
    run(text_match={'message': 'login failed'})


def test_date_histogram_is_limited_to_the_search_time_field(fake):
    with pytest.raises(server.McpError) as error:
        run(aggs=[{'type': 'date_histogram', 'field': 'deviceReceiptTime', 'interval': '1s'}])
    assert error.value.code == 'BAD_AGG' and 'search time field' in str(error.value)
    run(aggs=[{'type': 'date_histogram', 'interval': '1h'}])


# ---- Tier 2 ------------------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize('vendor,product,expected', [
    (['Radware'], ['DefensePro'], False), (['Radware', 'Fortinet'], ['DefensePro'], True),
    (['Radware'], ['DefensePro', 'Extra'], False), (['Radware'], ['Other'], True), (['Fortinet'], ['DefensePro'], True)])
def test_content_check_flags_any_foreign_vendor_and_all_unexpected_products(monkeypatch, vendor, product, expected):
    monkeypatch.setattr(server, 'VENDOR_FIELD', 'deviceVendor')
    monkeypatch.setattr(server, 'SOURCES', {'families': [{'family': 'arc-radware', 'index_patterns': ['logstash-arc-radware-*'], 'vendor': ['Radware'], 'product': ['DefensePro']}]})
    assert server.content_check('logstash-arc-radware-20261204', {'vendor': vendor, 'product': product})[0] is expected


def test_audit_hash_covers_the_whole_query_and_auth_failures_are_logged(fake, caplog):
    caplog.set_level(logging.INFO, logger='es_mcp.audit')
    run(query='a:1 ' + ' ' * 400 + 'x:1')
    run(query='a:1 ' + ' ' * 400 + 'x:2')
    lines = [json.loads(r.getMessage()) for r in caplog.records if r.name == 'es_mcp.audit']
    assert len(lines[0]['args_sha256']) == 64 and lines[0]['args_sha256'] != lines[1]['args_sha256'] and lines[0]['args'] == lines[1]['args']


def test_bad_timestamps_and_non_json_answers_get_error_codes(fake, monkeypatch):
    with pytest.raises(server.McpError) as error:
        run(start='garbage')
    assert error.value.code == 'BAD_WINDOW'
    monkeypatch.undo()
    mock_es(monkeypatch, ResponseStream([b'<html>proxy error</html>']))
    with pytest.raises(server.McpError) as error:
        asyncio.run(server.es('GET', '/_resolve/index/logstash-*'))
    assert error.value.code == 'UPSTREAM_ERROR' and 'not JSON' in str(error.value)


def test_verbose_mapping_does_not_list_backing_indices_and_names_are_marked_untrusted(fake):
    assert 'indices' not in asyncio.run(server.get_mapping(index='logstash-arc-radware-2026.01.01', verbose=True))
    assert asyncio.run(server.get_mapping(index='logstash-arc-radware-2026.01.01'))['untrusted_names'] is True


@pytest.mark.parametrize('patterns,ok', [('logstash-*', True), ('-logstash*', False), ('ab*', False), ('logstash-*,-secret*', False), ('**', False)])
def test_index_pattern_config_is_validated_at_startup(tmp_path, patterns, ok):
    env = {'ES_URL': 'https://es.invalid:9200', 'ES_API_KEY': 'synthetic-key', 'MCP_TOKEN': 'a' * 32, 'ES_INDEX_PATTERNS': patterns, 'TMPDIR': str(tmp_path)}
    result = subprocess.run([sys.executable, '-I', '-B', '-c', 'import runpy,sys; runpy.run_path(sys.argv[1], run_name="pattern_test")', str(Path(server.__file__).resolve())],
                            cwd=tmp_path, env=env, capture_output=True, text=True, timeout=30)
    assert (result.returncode == 0) is ok
    if not ok:
        assert 'ValueError' in result.stderr
