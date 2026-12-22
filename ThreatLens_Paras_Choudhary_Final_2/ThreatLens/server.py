import asyncio, csv, io, re, json, time, secrets, hmac, sqlite3
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from starlette.concurrency import run_in_threadpool
from core import risk, parse, stix
from store import db, init, uid, digest, create_user, password, ROLES, ROOT, rows, get, save, log, verify, active, ingest, event
from sources import configure, worker, FEEDS, enrich, poll

@asynccontextmanager
async def lifespan(app):
    init()
    configure()
    tasks = [asyncio.create_task(worker(k)) for k in FEEDS]
    yield
    for t in tasks:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
app = FastAPI(lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['localhost', '127.0.0.1', 'testserver'])
API = '/api/v1'

def origin_ok(r):
    return r.headers.get('origin') in {None, 'http://' + r.headers.get('host', ''), 'https://' + r.headers.get('host', '')}

@app.middleware('http')
async def guard(r: Request, next):
    if r.method != 'GET' and (not origin_ok(r) or r.headers.get('content-type', '').split(';')[0] != 'application/json'):
        return JSONResponse({'detail': 'Expected same-origin JSON'}, 403)
    if int(r.headers.get('content-length', '0')) > 3000000:
        return JSONResponse({'detail': 'Limit 3 MB'}, 413)
    response = await next(r)
    response.headers.update({'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'"})
    return response

def user(c, r, perm=None):
    """Reject missing sessions or roles without the requested permission."""
    token = r.cookies.get('tl', '')
    a = c.execute('select users.name,role from sessions join users using(name) where token=? and expires>?', (digest(token), time.time())).fetchone()
    if not a:
        raise HTTPException(401, 'Sign in again')
    rights = ROLES[a['role']].split()
    if perm and perm not in rights:
        raise HTTPException(403, 'Your role cannot perform this action')
    return dict(a, rights=rights)

def login(d, r):
    """Verify local credentials, throttle repeated failures and issue an opaque cookie."""
    name = str(d.get('name', ''))[:60]
    p = str(d.get('password', ''))[:256]
    with db(True) as c:
        now = time.time()
        c.execute('delete from failures where at<?', (now - 300,))
        c.execute('delete from sessions where expires<?', (now,))
        if c.execute('select count(*) from failures where name=?', (name,)).fetchone()[0] >= 5:
            log(c, name, 'Sign-in throttled')
            return JSONResponse({'detail': 'Too many attempts. Retry after five minutes.'}, 429)
        a = c.execute('select * from users where name=?', (name,)).fetchone()
        test = password(p, a['salt'] if a else '00' * 16)
        if not a or not hmac.compare_digest(test, a['pw']):
            c.execute('insert into failures values(?,?)', (name, now))
            log(c, name, 'Failed sign-in')
            return JSONResponse({'detail': 'Invalid account or password'}, 401)
        c.execute('delete from failures where name=?', (name,))
        token = secrets.token_urlsafe(40)
        c.execute('insert into sessions values(?,?,?)', (digest(token), name, now + 28800))
        log(c, name, 'Signed in')
    response = JSONResponse({'ok': True})
    response.set_cookie('tl', token, max_age=28800, httponly=True, samesite='strict', secure=r.url.scheme == 'https')
    return response

@app.get('/health')
def health():
    with db() as c:
        c.execute('select 1')
    return {'status': 'ok'}

def snapshot(c, u):
    """Filter the response for the authenticated role before it leaves the server."""
    xs = rows(c, 'ioc')
    for x in xs:
        x.update(risk(x))
        if x['status'] == 'Active' and (not active(x)):
            x['status'] = 'Expired'
    xs.sort(key=lambda x: -x['score'])
    alerts = [a for a in rows(c, 'alert') if a['recipient'] in ('All', u['name']) or 'rules' in u['rights']]
    cases = rows(c, 'case')
    events = rows(c, 'event')
    data = dict(user=u, roles=list(ROLES), counts=[sum((active(x) for x in xs)), sum((active(x) and x['score'] >= 85 for x in xs)), sum((a['state'] not in ('Resolved', 'Closed') for a in alerts)), sum((i['state'] != 'Resolved' for i in cases))], points=[dict(city=x['origin'], lastSeen=x['seen'] * 1000, score=x['score'], category=x['category'], sources=list(x['sources']), severity=x['severity']) for x in xs], targets=[dict(city=e['target'], score=70) for e in events if e['ioc']])
    if 'read' in u['rights']:
        data.update(iocs=xs, events=events, alerts=alerts, cases=cases, feeds=rows(c, 'feed'), hunts=[h for h in rows(c, 'hunt') if h['owner'] == u['name']])
    if 'audit' in u['rights']:
        data.update(audit=[dict(i) for i in c.execute('select * from audit order by n desc limit 100')], valid=verify(c))
    if 'users' in u['rights']:
        data.update(users=[dict(i) for i in c.execute('select name,role from users')], rules=rows(c, 'rule'))
    return data

@app.get(API + '/state')
def state(request: Request):
    with db() as c:
        return snapshot(c, user(c, request))

@app.get(API + '/search')
def search(request: Request, q: str='', kind: str='ioc', category: str='', source: str='', severity: str=''):
    with db() as c:
        user(c, request, 'read')
        if kind not in ['ioc', 'event']:
            raise HTTPException(400, 'Invalid type')
        query = 'select records.body from records where kind=?'
        args = [kind]
        terms = re.findall('\\w+', q[:160])[:15]
        if terms:
            query += ' and rowid in (select rowid from search where search match ?)'
            args.append(' AND '.join(('"' + i + '"*' for i in terms)))
        results = [json.loads(i[0]) for i in c.execute(query, args)]
        if kind == 'event':
            return results
        return [dict(x, **risk(x)) for x in results if (not category or x['category'] == category) and (not source or source in x['sources']) and (not severity or risk(x)['severity'] == severity)]

@app.get(API + '/export/{fmt}')
def export(fmt: str, request: Request):
    with db(True) as c:
        u = user(c, request, 'export')
        xs = [x for x in rows(c, 'ioc') if x['tlp'] == 'CLEAR' and active(x)]
        log(c, u['name'], 'Exported active CLEAR indicators • ' + fmt[:12])
        if fmt == 'stix':
            return JSONResponse(dict(type='bundle', id='bundle--' + uid(), objects=[stix(x) for x in xs]), headers={'Content-Disposition': 'attachment; filename=indicators.json'})
        if fmt != 'csv':
            raise HTTPException(404)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(['value', 'type', 'score', 'category', 'sources', 'sightings'])
        for x in xs:
            vals = [x['value'], x['type'], risk(x)['score'], x['category'], ' | '.join(x['sources']), x['hits']]
            w.writerow(["'" + str(v) if str(v).lstrip().startswith(('=', '+', '-', '@')) else v for v in vals])
        return Response(buf.getvalue(), media_type='text/csv', headers={'Content-Disposition': 'attachment; filename=indicators.csv'})
permissions = {'import': 'write', 'event': 'write', 'edit': 'write', 'enrich': 'write', 'alert': 'triage', 'case': 'cases', 'note': 'cases', 'rule': 'rules', 'feed': 'feeds', 'account': 'users', 'hunt': 'hunt', 'logout': None}

def required(d, k, n=100):
    v = d[k].strip()
    if not v or len(v) > n:
        raise ValueError('Check ' + k)
    return v

def choose(v, opts):
    if v not in opts:
        raise ValueError('Invalid selection')
    return v

def change(action, d, r):
    """Authorize each action before committing the record and its audit entry."""
    if action == 'login':
        return login(d, r)
    if action not in permissions:
        raise HTTPException(404)
    key = d.get('id', '')
    result = {'message': 'Saved'}
    if action == 'enrich':
        with db() as c:
            user(c, r, 'write')
            x = get(c, 'ioc', key)
            if x['tlp'] != 'CLEAR' or d.get('consent') != True:
                raise ValueError('Only approved CLEAR lookups allowed')
        reports, failed = enrich(x)
    with db(True) as c:
        u = user(c, r, permissions[action])
        who = u['name']
        if action == 'logout':
            c.execute('delete from sessions where token=?', (digest(r.cookies['tl']),))
            result = JSONResponse({'ok': True})
            result.delete_cookie('tl')
        elif action == 'import':
            items = parse(d['text'])
            if not 1 <= len(items) <= 5000:
                raise ValueError('Use 1 to 5000 indicators')
            source = 'Import • ' + required(d, 'source', 60)
            stats = ingest(c, items, source)
            result = dict(message=f"{stats['added']} added, {stats['updated']} updated", **stats)
            key = source + ' ' + result['message']
        elif action == 'event':
            for k in ['host', 'context', 'value']:
                required(d, k, 1500)
            result = dict(message=event(c, d))
            key = result['message'] + ' ' + d['host'][:80]
        elif action == 'edit':
            x = get(c, 'ioc', key)
            x.update(status=choose(d['status'], ['Active', 'Under review', 'Whitelisted', 'Expired']), tlp=choose(d['tlp'], ['CLEAR', 'GREEN', 'AMBER', 'RED']), modified=time.time(), expiry=max(0, int(d.get('expiry') or 0)))
            for k in ['tags', 'notes', 'technique', 'category']:
                x[k] = str(d.get(k, x[k]))[:1500]
            save(c, 'ioc', x)
        elif action == 'enrich':
            if get(c, 'ioc', key)['tlp'] != 'CLEAR':
                raise ValueError('Classification changed')
            for source, report in reports.items():
                ingest(c, [report], source)
            result = dict(message='Updated ' + ', '.join(reports) + (' • failed ' + ', '.join(failed) if failed else ''))
        elif action == 'alert':
            a = get(c, 'alert', key)
            if a['recipient'] not in ['All', who] and 'rules' not in u['rights']:
                raise HTTPException(403)
            a.update(state=choose(d['state'], ['New', 'Acknowledged', 'In progress', 'Resolved', 'Closed']), owner=d['owner'][:80])
            save(c, 'alert', a)
            key += ' ' + a['state']
        elif action == 'case':
            x = get(c, 'ioc', key)
            case = dict(id=uid(), value=x['value'], ioc=key, title=required(d, 'title'), owner=who, state='Open', at=time.time(), timeline=[dict(at=time.time(), actor=who, text='Opened at risk score ' + str(risk(x)['score']))])
            save(c, 'case', case)
            key = case['id']
        elif action == 'note':
            i = get(c, 'case', key)
            i.update(state=choose(d['state'], ['Open', 'In progress', 'Resolved']), owner=required(d, 'owner'))
            i['timeline'].append(dict(at=time.time(), actor=who, text=i['state'] + ' • ' + required(d, 'text', 2000)))
            save(c, 'case', i)
        elif action == 'rule':
            target = choose(d['recipient'], ['All'] + [i[0] for i in c.execute("select name from users where role!='Executive'")])
            save(c, 'rule', dict(id=uid(), minimum=choose(int(d['minimum']), range(101)), hits=choose(int(d['hits']), range(1001)), recipient=target, category=d['category'][:80].strip(), source=d['source'][:100].strip()))
            key = target
        elif action == 'feed':
            f = get(c, 'feed', key)
            f.update(enabled=bool(d['enabled']), seconds=max(FEEDS[key][1], min(604800, int(d['seconds']))), last=0)
            save(c, 'feed', f)
        elif action == 'account':
            name = required(d, 'name', 40)
            if not re.fullmatch('[A-Za-z0-9_.-]+', name) or len(d['password']) < 12 or len(d['password']) > 128:
                raise ValueError('Use a valid name and 12–128 character password')
            create_user(c, name, d['password'], choose(d['role'], list(ROLES)))
            key = name + ' ' + d['role']
        elif action == 'hunt':
            save(c, 'hunt', dict(id=uid(), owner=who, query=required(d, 'query', 160)))
        log(c, who, action + ' ' + str(key)[:180])
    return result

@app.post(API + '/{action}')
async def post(action: str, request: Request):
    try:
        d = await request.json()
        if not isinstance(d, dict):
            raise ValueError('JSON object required')
        return await run_in_threadpool(change, action, d, request)
    except (ValueError, KeyError, TypeError, AttributeError, IndexError, sqlite3.IntegrityError) as e:
        raise HTTPException(400, str(e)[:140] if isinstance(e, ValueError) else 'Invalid or duplicate record') from None

def revision(ws):
    with db() as c:
        user(c, ws)
        return c.execute('select max(n) from audit').fetchone()[0]

@app.websocket(API + '/stream')
async def stream(ws: WebSocket):
    """Notify clients of a revision. Each client reloads its own authorized snapshot."""
    if not origin_ok(ws):
        return await ws.close(code=1008)
    try:
        last = await asyncio.to_thread(revision, ws)
        await ws.accept()
        while True:
            await asyncio.sleep(1)
            current = await asyncio.to_thread(revision, ws)
            if current != last:
                await ws.send_json({'revision': current})
                last = current
            else:
                await ws.send_json({'heartbeat': True})
    except HTTPException:
        await ws.close(code=1008)
    except (WebSocketDisconnect, OSError):
        pass
app.mount('/', StaticFiles(directory=ROOT / 'web', html=True))
