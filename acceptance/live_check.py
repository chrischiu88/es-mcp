"""Live acceptance run for the 2026-12-05 es-mcp enhancements. Read-only; talks to the DEPLOYED MCP endpoint over HTTP.

The ES key never leaves the server: this script needs only the MCP URL and an MCP token (environment variable MCP_TOKEN, never printed).
    export MCP_TOKEN=...            # the caller token, not the Elasticsearch key
    python acceptance/live_check.py --url http://localhost:8000/mcp --ip 192.0.2.10 \
        --start 2026-12-04T00:00:00Z --end 2026-12-04T12:00:00Z --kibana-count 123 \
        --text-field message --text-word refused --keyword-field event.action --keyword-value drop \
        --week-start 2026-11-28T00:00:00Z --week-end 2026-12-05T00:00:00Z
Kibana side: FROM logstash-* | WHERE KQL("<IP>") | STATS COUNT(*)  over the same window. Pass the exact KQL text with --kql if it is not the bare IP.
Requires only httpx. Output is a markdown table; it never prints the token or event content.
"""
import argparse
import asyncio
import json
import os
import re
import sys

import httpx

HEADERS = {'Accept': 'application/json, text/event-stream'}


class Mcp:
    def __init__(self, client, url, token):
        self.client, self.url, self.token, self.counter = client, url, token, 0

    async def call(self, tool, **arguments):
        """Return (structured result or None, error text or None)."""
        self.counter += 1
        response = await self.client.post(self.url, headers=dict(HEADERS, Authorization='Bearer ' + self.token), timeout=120,
                                          json={'jsonrpc': '2.0', 'id': self.counter, 'method': 'tools/call',
                                                'params': {'name': tool, 'arguments': arguments}})
        if response.status_code != 200:
            return None, f'HTTP {response.status_code} {response.text[:120]}'
        result = response.json().get('result') or {}
        text = ''.join(c.get('text', '') for c in result.get('content', []))
        if result.get('isError'):
            return None, text
        if isinstance(result.get('structuredContent'), dict):
            return result['structuredContent'], None
        try:
            return json.loads(text), None
        except ValueError:
            return None, f'unreadable result: {text[:120]}'


def code_of(error):
    match = re.search(r'\[([A-Z_]+)\]', error or '')
    return match.group(1) if match else None


async def run(a, client, token):
    mcp = Mcp(client, a.url, token)
    rows = []
    add = lambda number, name, status, detail: rows.append((number, name, status, detail))
    kql = a.kql or a.ip

    result, error = await mcp.call('search_events', index=a.index, start=a.start, end=a.end, query=kql, limit=1, track_total_hits=True)
    if error:
        add(1, f'KQL count vs Kibana (query: {kql})', 'FAIL', error[:200])
    else:
        total, meta = result['meta']['total'], result['meta']
        diff = total['value'] - a.kibana_count
        add(1, f'KQL count vs Kibana (query: {kql})', 'PASS' if total['relation'] == 'eq' and diff == 0 else 'REVIEW',
            f"mcp={total['value']} ({total['relation']}), kibana={a.kibana_count}, diff={diff}, indices searched={meta['indices']['searched']}, "
            f"excluded by window={meta['indices']['excluded_by_window']}, partial={meta['partial']} (explain any difference: alias coverage, window edge, cap)")

    for label, kwargs in (('text_match', {'text_match': {a.text_field: a.text_word}}), ('keyword filter', {'filters': {a.keyword_field: a.keyword_value}})):
        result, error = await mcp.call('search_events', index=a.index, start=a.start, end=a.end, limit=1, **kwargs)
        add(2, f'{label} {list(kwargs.values())[0]}', 'FAIL' if error else 'MANUAL',
            error[:200] if error else f"total={result['meta']['total']['value']} ({result['meta']['total']['relation']}); compare with the count you expect")
    _, error = await mcp.call('search_events', index=a.index, start=a.start, end=a.end, limit=1, filters={a.text_field: a.text_word})
    add(2, 'exact filter on text field is refused', 'PASS' if code_of(error) == 'FIELD_IS_TEXT' else 'FAIL', (error or 'was accepted')[:200])

    result, error = await mcp.call('search_events', index=a.week_index, start=a.week_start, end=a.week_end, limit=1)
    if error:
        add(3, '7-day wildcard search', 'FAIL', f'{error[:200]} (TOO_BROAD: narrow the pattern or raise ES_MCP_MAX_EXPANDED_INDICES; a timeout shows as partial=true: raise ES_MCP_SEARCH_TIMEOUT_SECONDS)')
    else:
        m = result['meta']
        add(3, '7-day wildcard search', 'PASS', f"total={m['total']['value']} ({m['total']['relation']}), indices={m['indices']['searched']}, "
            f"excluded by window={m['indices']['excluded_by_window']}, truncated={m['truncated']}, partial={m['partial']}")

    asc, e1 = await mcp.call('search_events', index=a.index, start=a.start, end=a.end, sort='asc', limit=1, fields=[a.time_field])
    desc, e2 = await mcp.call('search_events', index=a.index, start=a.start, end=a.end, sort='desc', limit=100, fields=[a.time_field])
    if e1 or e2:
        add(4, 'sort asc gives the earliest event', 'FAIL', (e1 or e2)[:200])
    else:
        first = asc['hits']['hits'][0]['_source'].get(a.time_field) if asc['hits']['hits'] else None
        times = [t for t in (h['_source'].get(a.time_field) for h in desc['hits']['hits']) if t]
        complete = not desc['meta']['truncated']
        ok = bool(first and times and first <= min(times) and (not complete or first == min(times)))
        add(4, 'sort asc gives the earliest event', 'PASS' if ok else 'REVIEW', f"asc first={first}; newest-100 page min={min(times) if times else None}; that page is complete={complete}")

    _, error = await mcp.call('search_events', index=a.index, start='2026-01-01T00:00:00Z', end='2026-01-09T00:00:01Z')
    add(5, 'window longer than 7 days is refused', 'PASS' if code_of(error) == 'BAD_WINDOW' else 'FAIL', (error or 'was accepted')[:200])
    add(5, 'scan limit refuses oversized searches (TOO_BROAD)', 'OFFLINE', 'proven by tests/test_p0.py; cannot be forced remotely without changing the server setting')

    mapping, error = await mcp.call('get_mapping', index=a.index_exact)
    if error:
        add(6, 'get_mapping default size', 'FAIL', error[:200])
    else:
        size = len(json.dumps(mapping, indent=2, ensure_ascii=False))
        add(6, 'get_mapping default size', 'PASS' if size < 5000 else 'FAIL', f"{size} characters, matched_fields={mapping['matched_fields']}, next_offset={mapping['next_offset']}")

    for name in (a.forbidden_index, 'definitely-not-authorized'):
        _, error = await mcp.call('search_events', index=name, start=a.start, end=a.end)
        add(7, f'unauthorized index {name}', 'PASS' if code_of(error) == 'INDEX_NOT_AUTHORIZED' else 'FAIL', (error or 'was accepted')[:200])
    return rows


def render(rows):
    lines = ['| # | Check | Result | Detail |', '|---|---|---|---|']
    lines += [f'| {n} | {name} | {status} | {detail} |' for n, name, status, detail in rows]
    return '\n'.join(lines)


def parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for flag, default in (('--index', 'logstash-*'), ('--time-field', '@timestamp'), ('--forbidden-index', '.kibana'), ('--week-index', 'logstash-arc-radware-*'), ('--kql', None)):
        p.add_argument(flag, default=default)
    for flag in ('--url', '--ip', '--start', '--end', '--text-field', '--text-word', '--keyword-field', '--keyword-value', '--week-start', '--week-end', '--index-exact'):
        p.add_argument(flag, required=flag != '--index-exact')
    p.add_argument('--kibana-count', type=int, required=True)
    return p


async def main(argv):
    a = parser().parse_args(argv)
    a.index_exact = a.index_exact or a.week_index
    token = os.environ.get('MCP_TOKEN', '')
    if not token:
        sys.exit('Set the MCP_TOKEN environment variable to the MCP caller token')
    async with httpx.AsyncClient() as client:
        rows = await run(a, client, token)
    print(render(rows))
    return 1 if any(r[2] == 'FAIL' for r in rows) else 0


if __name__ == '__main__':
    sys.exit(asyncio.run(main(sys.argv[1:])))
