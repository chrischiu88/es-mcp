"""P1 features: richer filters, field verification, aggregations, max_field_length, compact get_mapping. Offline."""
import asyncio
import json

import pytest

from test_p0 import FakeES, START, END, hits
import server

CAPS = {
    'message': {'text': {'type': 'text'}},
    'message.keyword': {'keyword': {'type': 'keyword'}},
    'source.ip': {'ip': {'type': 'ip'}},
    'dest.port': {'long': {'type': 'long'}},
    'event.action': {'keyword': {'type': 'keyword'}},
    'summary': {'text': {'type': 'text'}},
    '@timestamp': {'date': {'type': 'date'}},
    'mixed': {'ip': {'type': 'ip'}, 'keyword': {'type': 'keyword'}},
    '_id': {'_id': {'type': '_id', 'metadata_field': True}},
    'source': {'object': {'type': 'object'}},
}


class P1Fake(FakeES):
    def __init__(self, caps=None, **kw):
        super().__init__(**kw)
        self.caps = CAPS if caps is None else caps

    async def __call__(self, method, path, body=None, params=None):
        if path.endswith('/_field_caps'):
            self.calls.append((method, path, body, params))
            wanted = params['fields']
            if wanted.endswith('*'):
                keep = {k: v for k, v in self.caps.items() if k.startswith(wanted[:-1])}
            else:
                keep = {k: v for k, v in self.caps.items() if k in wanted.split(',')}
            return {'indices': ['x'], 'fields': keep}
        return await super().__call__(method, path, body, params)


@pytest.fixture
def fake(monkeypatch):
    server.CURSORS.clear()
    server.FIELD_CAPS_CACHE.clear()
    f = P1Fake()
    monkeypatch.setattr(server, 'es', f)
    return f


def run(**kwargs):
    params = dict(index='logstash-arc-radware-2026.01.01', start=START, end=END)
    params.update(kwargs)
    return asyncio.run(server.search_events(**params))


def query_of(fake):
    return fake.searches()[-1][2]['query']['bool']


# ---- 6. filters ---------------------------------------------------------------------------

def test_string_filter_is_still_a_single_term(fake):
    run(filters={'source.ip': '192.0.2.1'})
    assert query_of(fake)['filter'][1] == {'term': {'source.ip': '192.0.2.1'}}


def test_cidr_on_ip_field_passes_through_unchanged(fake):
    run(filters={'source.ip': '10.0.0.0/8'})
    assert query_of(fake)['filter'][1] == {'term': {'source.ip': '10.0.0.0/8'}}


def test_multi_value_exclude_exists_and_not_exists(fake):
    run(filters={'event.action': ['drop', 'deny']}, exclude={'source.ip': '10.0.0.1', 'dest.port': ['80', '443']},
        exists=['dest.port'], not_exists=['summary.x'] if False else ['event.action'])
    bool_query = query_of(fake)
    assert {'terms': {'event.action': ['drop', 'deny']}} in bool_query['filter']
    assert {'exists': {'field': 'dest.port'}} in bool_query['filter']
    assert bool_query['must_not'] == [{'term': {'source.ip': '10.0.0.1'}}, {'terms': {'dest.port': ['80', '443']}},
                                      {'exists': {'field': 'event.action'}}]


def test_no_must_not_key_when_unused(fake):
    run(filters={'source.ip': '192.0.2.1'})
    assert 'must_not' not in query_of(fake)


@pytest.mark.parametrize('bad', [[], ['x'] * 101, ['x' * 1025]])
def test_filter_list_bounds(fake, bad):
    with pytest.raises(ValueError):
        run(filters={'event.action': bad})
    assert not fake.searches()


def test_text_match_is_all_words_and_phrase_is_adjacent(fake):
    run(text_match={'message': 'connection refused'}, text_phrase={'summary': 'port scan'})
    filters = query_of(fake)['filter']
    assert {'match': {'message': {'query': 'connection refused', 'operator': 'and'}}} in filters
    assert {'match_phrase': {'summary': 'port scan'}} in filters


@pytest.mark.parametrize('kwargs', [dict(text_match={'message': ''}), dict(text_phrase={'message': '  '}), dict(text_match={'message': 'x' * 1025})])
def test_text_values_validated(fake, kwargs):
    with pytest.raises(ValueError):
        run(**kwargs)
    assert not fake.searches()


# ---- field verification: the silent-zero traps ---------------------------------------------

def test_exact_filter_on_text_field_is_refused_with_keyword_hint(fake):
    with pytest.raises(server.McpError) as error:
        run(filters={'message': 'connection refused'})
    assert error.value.code == 'FIELD_IS_TEXT' and 'message.keyword' in str(error.value) and 'text_match' in str(error.value)
    assert not fake.searches()


def test_text_field_without_keyword_subfield_says_so(fake):
    with pytest.raises(server.McpError) as error:
        run(exclude={'summary': 'x'})
    assert error.value.code == 'FIELD_IS_TEXT' and 'no keyword sub-field' in str(error.value)


def test_keyword_subfield_and_keyword_fields_are_accepted(fake):
    run(filters={'message.keyword': 'exact line', 'event.action': 'drop', 'dest.port': '443'})
    assert fake.searches()


def test_unknown_field_is_an_error_not_zero_hits(fake):
    for kwargs in (dict(filters={'nope': 'x'}), dict(exclude={'nope': 'x'}), dict(exists=['nope']), dict(text_match={'nope': 'x'})):
        with pytest.raises(server.McpError) as error:
            run(**kwargs)
        assert error.value.code == 'UNKNOWN_FIELD'
    assert not fake.searches()


def test_text_search_on_text_field_is_accepted(fake):
    run(text_match={'message': 'refused'})
    assert fake.searches()


def test_field_caps_requested_for_fields_and_keyword_companions_and_cached(fake):
    fake.search_result = hits(1)                # a zero-hit answer adds one time-field check; these tests are about the normal path
    run(filters={'event.action': 'drop'})
    run(filters={'event.action': 'drop'})
    caps_calls = [c for c in fake.calls if c[1].endswith('/_field_caps')]
    assert len(caps_calls) == 1
    assert caps_calls[0][3]['fields'] == 'event.action,event.action.keyword'
    assert caps_calls[0][3]['include_unmapped'] == 'false'


def test_search_without_field_conditions_makes_no_field_caps_call(fake):
    fake.search_result = hits(1)                # a zero-hit answer adds one time-field check; these tests are about the normal path
    run(query='a:b')
    assert not [c for c in fake.calls if c[1].endswith('/_field_caps')]


def test_cursor_pages_skip_the_field_check(fake):
    fake.search_result = hits(2, total=9)
    first = run(limit=2, paginate=True, filters={'event.action': 'drop'})
    before = len([c for c in fake.calls if c[1].endswith('/_field_caps')])
    run(limit=2, filters={'event.action': 'drop'}, cursor=first['meta']['next_cursor'])
    assert len([c for c in fake.calls if c[1].endswith('/_field_caps')]) == before


# ---- 7. aggregations -------------------------------------------------------------------------

def test_multiple_aggregations_are_built_and_validated_fields_checked(fake):
    run(aggs=[{'type': 'terms', 'field': 'event.action', 'size': 100},
              {'type': 'date_histogram', 'interval': '5m', 'name': 'per_5m'},
              {'type': 'cardinality', 'field': 'source.ip'}])
    aggs = fake.searches()[0][2]['aggs']
    assert aggs['terms_1'] == {'terms': {'field': 'event.action', 'size': 100}}
    assert aggs['per_5m'] == {'date_histogram': {'field': '@timestamp', 'fixed_interval': '5m'}}
    assert aggs['cardinality_3'] == {'cardinality': {'field': 'source.ip', 'precision_threshold': 3000}}


def test_legacy_aggregate_field_unchanged(fake):
    run(aggregate_field='event.action')
    assert fake.searches()[0][2]['aggs'] == {'top_values': {'terms': {'field': 'event.action', 'size': 20}}}


@pytest.mark.parametrize('spec', [
    {'type': 'terms', 'field': 'event.action', 'size': 101},
    {'type': 'terms', 'field': 'event.action', 'size': 0},
    {'type': 'date_histogram', 'interval': '2w'},
    {'type': 'date_histogram'},
    {'type': 'script', 'field': 'x'},
    {'type': 'terms', 'field': 'event.action', 'name': 'Bad Name'},
    {'type': 'terms'},
])
def test_bad_aggregation_specs_rejected(fake, spec):
    with pytest.raises(ValueError):
        run(aggs=[spec])
    assert not fake.searches()


def test_too_many_aggregations_and_duplicate_names(fake):
    spec = {'type': 'terms', 'field': 'event.action'}
    with pytest.raises(server.McpError):
        run(aggs=[dict(spec, name=f'a{i}') for i in range(6)])
    with pytest.raises(server.McpError):
        run(aggs=[dict(spec, name='same'), dict(spec, name='same')])
    with pytest.raises(server.McpError):
        run(aggregate_field='event.action', aggs=[dict(spec, name=f'a{i}') for i in range(5)])


def test_histogram_bucket_count_is_bounded(fake):
    with pytest.raises(server.McpError) as error:
        run(start='2026-01-01T00:00:00Z', end='2026-01-08T00:00:00Z', aggs=[{'type': 'date_histogram', 'interval': '1m'}])
    assert error.value.code == 'BAD_AGG'
    run(start='2026-01-01T00:00:00Z', end='2026-01-08T00:00:00Z', aggs=[{'type': 'date_histogram', 'interval': '1h'}])


def test_aggregation_on_text_or_wrong_type_refused(fake):
    with pytest.raises(server.McpError) as error:
        run(aggs=[{'type': 'terms', 'field': 'message'}])
    assert error.value.code == 'FIELD_IS_TEXT' and 'message.keyword' in str(error.value)
    with pytest.raises(server.McpError) as error:
        run(aggs=[{'type': 'cardinality', 'field': 'summary'}])
    assert error.value.code == 'FIELD_IS_TEXT'
    with pytest.raises(server.McpError) as error:
        run(aggs=[{'type': 'date_histogram', 'field': 'event.action', 'interval': '1h'}])
    assert error.value.code == 'BAD_AGG'


def test_aggregation_notes_report_other_docs_and_error_bound(fake):
    fake.search_result = hits(1)
    fake.search_result['aggregations'] = {
        'terms_1': {'doc_count_error_upper_bound': 4, 'sum_other_doc_count': 77, 'buckets': [{'key': 'a', 'doc_count': 5}]},
        'cardinality_2': {'value': 12}, 'per_5m': {'buckets': [{}, {}, {}]}}
    notes = {n['name']: n for n in run(aggs=[{'type': 'terms', 'field': 'event.action'}])['meta']['aggregations']}
    assert notes['terms_1'] == {'name': 'terms_1', 'buckets': 1, 'sum_other_doc_count': 77, 'doc_count_error_upper_bound': 4,
                                'other_values_not_shown': True}
    assert notes['cardinality_2']['approximate'] is True and notes['per_5m']['buckets'] == 3


# ---- 8. max_field_length ---------------------------------------------------------------------

def test_long_fields_are_clipped_and_reported(fake):
    fake.search_result = hits(2)
    fake.search_result['hits']['hits'][0]['_source'] = {'message': 'x' * 100, 'short': 'ok', 'nested': {'raw': ['y' * 50, 'z']}}
    fake.search_result['hits']['hits'][1]['_source'] = {'message': 'fine'}
    result = run(max_field_length=20)
    first, second = result['hits']['hits']
    assert first['_source']['message'] == 'x' * 20 + '…' and first['_source']['short'] == 'ok'
    assert first['_source']['nested']['raw'] == ['y' * 20 + '…', 'z']
    assert first['_truncated_fields'] == ['message', 'nested.raw'] and '_truncated_fields' not in second
    assert result['meta']['field_truncation'] == {'max_field_length': 20, 'truncated_values': 2, 'hits_with_truncation': 1,
                                                  'fields': {'message': 1, 'nested.raw': 1}}


def test_no_clipping_by_default_and_value_bounds(fake):
    fake.search_result = hits(1)
    fake.search_result['hits']['hits'][0]['_source'] = {'message': 'x' * 5000}
    result = run()
    assert len(result['hits']['hits'][0]['_source']['message']) == 5000 and 'field_truncation' not in result['meta']
    for bad in (0, 15, 100_001):
        with pytest.raises(server.McpError):
            run(max_field_length=bad)


# ---- 9. get_mapping --------------------------------------------------------------------------

def mapping(**kwargs):
    kwargs.setdefault('index', 'logstash-arc-radware-2026.01.01')
    return asyncio.run(server.get_mapping(**kwargs))


def test_default_mapping_is_compact_name_to_type_without_metadata_or_objects(fake):
    result = mapping()
    assert result['fields']['message'] == 'text' and result['fields']['message.keyword'] == 'keyword'
    assert result['fields']['mixed'] == 'ip|keyword'
    assert '_id' not in result['fields'] and 'source' not in result['fields']
    assert result['next_offset'] is None and result['matched_fields'] == result['returned']


def test_prefix_is_pushed_to_es_and_type_filters(fake):
    mapping(name_prefix='source.')
    assert fake.calls[-1][3]['fields'] == 'source.*'
    assert mapping(type='keyword')['fields'] == {'event.action': 'keyword', 'message.keyword': 'keyword', 'mixed': 'ip|keyword'}
    assert mapping(type='object')['fields'] == {'source': 'object'}
    with pytest.raises(ValueError):
        mapping(name_prefix='a b')


def test_only_names_returns_a_list(fake):
    assert mapping(only_names=True, type='text')['fields'] == ['message', 'summary']


def test_verbose_returns_legacy_raw_response(fake):
    raw = mapping(verbose=True)
    assert raw['fields'] == CAPS and fake.calls[-1][3]['fields'] == '*'


def test_mapping_works_for_wildcards_and_rejects_unauthorized(fake):
    assert mapping(index='logstash-arc-radware-*')['indices_searched'] == 2
    with pytest.raises(server.McpError) as error:
        mapping(index='secret-1')
    assert error.value.code == 'INDEX_NOT_AUTHORIZED'


@pytest.mark.parametrize('bad', [dict(offset=-1), dict(limit=0), dict(limit=1001), dict(offset=100_001)])
def test_mapping_argument_bounds(fake, bad):
    with pytest.raises(server.McpError):
        mapping(**bad)


def test_huge_mapping_stays_under_5000_characters_and_pages_cover_everything_once(monkeypatch):
    big = {f'network.device.interface.counter_{i:05d}.value': {'keyword': {'type': 'keyword'}} for i in range(6000)}
    monkeypatch.setattr(server, 'es', P1Fake(caps=big))
    server.CURSORS.clear()
    seen, offset, pages = [], 0, 0
    while offset is not None:
        page = mapping(offset=offset, limit=1000)
        assert len(json.dumps(page, indent=2, ensure_ascii=False)) < 5000
        seen.extend(page['fields'])
        offset, pages = page['next_offset'], pages + 1
        assert pages < 500
    assert seen == sorted(big) and pages > 1


def test_default_page_for_huge_mapping_is_small_even_with_names_only(monkeypatch):
    big = {f'f{i}': {'keyword': {'type': 'keyword'}} for i in range(9000)}
    monkeypatch.setattr(server, 'es', P1Fake(caps=big))
    page = mapping(only_names=True)
    assert len(json.dumps(page, indent=2)) < 5000 and page['matched_fields'] == 9000 and 'offset=' in page['note']


def test_schema_lists_new_search_and_mapping_parameters():
    tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
    props = tools['search_events'].inputSchema['properties']
    assert {'exclude', 'exists', 'not_exists', 'text_match', 'text_phrase', 'aggs', 'max_field_length'} <= set(props)
    spec = json.dumps(tools['search_events'].inputSchema)
    assert 'date_histogram' in spec and 'cardinality' in spec
    mprops = tools['get_mapping'].inputSchema['properties']
    assert {'name_prefix', 'type', 'only_names', 'offset', 'limit', 'verbose'} <= set(mprops)
    assert mprops['only_names']['default'] is False and mprops['limit']['default'] == 200
