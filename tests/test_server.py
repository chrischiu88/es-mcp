import os
os.environ.update(ES_URL='https://es:9200', ES_API_KEY='test', MCP_TOKEN='a'*32, ES_INDEX_PATTERNS='siem-*')
import asyncio
import httpx
import server

def test_auth_and_discovery():
    async def run():
        async with server.mcp.session_manager.run():
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=server.app), base_url='http://localhost:8000') as c:
                assert (await c.post('/mcp', json={})).status_code == 401
                headers={'Authorization':'Bearer '+'a'*32, 'Accept':'application/json, text/event-stream'}
                r=await c.post('/mcp', headers=headers, json={'jsonrpc':'2.0','id':1,'method':'initialize','params':{'protocolVersion':'2025-03-26','capabilities':{},'clientInfo':{'name':'test','version':'1'}}})
                assert r.status_code == 200 and 'result' in r.json()
                r=await c.post('/mcp', headers=headers, json={'jsonrpc':'2.0','id':2,'method':'tools/list','params':{}})
                assert {x['name'] for x in r.json()['result']['tools']} == {'list_indices','get_mapping','search_events','describe_sources','describe_authorization'}
    asyncio.run(run())

def test_search_bounds_and_no_es_call(monkeypatch):
    async def check(index): return index
    calls=[]
    async def fake(*args, **kwargs):
        calls.append((args,kwargs)); return {'hits':{},'timed_out':False}
    monkeypatch.setattr(server,'checked',check)
    monkeypatch.setattr(server,'es',fake)
    async def run():
        for args in [dict(limit=101),dict(start='2025-12-20T00:00:00Z'),dict(time_field='bad*')]:
            params=dict(index='siem-test',start='2026-01-01T23:00:00Z',end='2026-01-02T00:00:00Z');params.update(args)
            try: await server.search_events(**params)
            except ValueError: pass
            else: raise AssertionError('Unsafe input accepted')
        assert not calls
        await server.search_events('siem-test','2026-01-01T23:00:00Z','2026-01-02T00:00:00Z',filters={'source.ip':'192.0.2.1'})
        searches=[c for c in calls if c[0][1].endswith('/_search')]
        assert searches[0][0][2]['query']['bool']['filter'][1] == {'term':{'source.ip':'192.0.2.1'}}
    asyncio.run(run())

def test_index_reject(monkeypatch):
    async def allowed(): return ['siem-test']
    monkeypatch.setattr(server,'indices',allowed)
    async def run():
        for name in ('*','_all','siem-test,secret','../secret','secret'):
            try: await server.checked(name)
            except ValueError: pass
            else: raise AssertionError(name)
    asyncio.run(run())
