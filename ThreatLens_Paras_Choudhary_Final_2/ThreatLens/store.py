import hashlib, hmac, json, os, sqlite3, time, uuid, secrets
from contextlib import contextmanager
from pathlib import Path
from core import canonical, risk
ROOT = Path(__file__).resolve().parent
HOME = Path(os.getenv('THREATLENS_HOME', ROOT / 'data'))
ROLES = {'Administrator': 'read write triage cases feeds audit rules users export hunt', 'Security Engineer': 'read write feeds audit export', 'Incident Responder': 'read write cases triage audit export', 'SOC Analyst': 'read write cases triage export hunt', 'Threat Hunter': 'read hunt export', 'Executive': ''}

def uid():
    return str(uuid.uuid4())

def digest(s):
    return hashlib.sha256(s.encode()).hexdigest()

def password(p, salt):
    return hashlib.scrypt(p.encode(), salt=bytes.fromhex(salt), n=2 ** 15, r=8, p=2, maxmem=128 * 1024 ** 2).hex()

def create_user(c, name, p, role):
    salt = secrets.token_hex(16)
    c.execute('insert into users values(?,?,?,?)', (name, salt, password(p, salt), role))

@contextmanager
def db(write=False):
    """Commit one operation as a unit. An exception rolls back every change."""
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    c = sqlite3.connect(HOME / 'soc.db', timeout=20)
    c.row_factory = sqlite3.Row
    try:
        with c:
            c.execute('begin immediate' if write else 'begin')
            yield c
    finally:
        c.close()

def init():
    """Create tables, full-text index, audit triggers and a starting rule on first use."""
    with db(True) as c:
        c.executescript("""
        PRAGMA journal_mode=WAL;
        create table if not exists users(name text primary key,salt text,pw text,role text);
        create table if not exists sessions(token text primary key,name text,expires real);
        create table if not exists failures(name text,at real);
        create table if not exists records(kind text,id text primary key,value text,body text);
        create index if not exists by_value on records(kind,value);
        create virtual table if not exists search using fts5(id UNINDEXED,body);
        create table if not exists audit(n integer primary key,at real,actor text,action text,prev text,signature text);
        create trigger if not exists no_update before update on audit begin select raise(abort,'append only'); end;
        create trigger if not exists no_delete before delete on audit begin select raise(abort,'append only'); end;
        """)
        if not (HOME / 'audit.key').exists():
            with (HOME / 'audit.key').open('xb') as f:
                f.write(secrets.token_bytes(32))
        if not rows(c, 'rule'):
            save(c, 'rule', dict(id=uid(), minimum=85, category='', source='', recipient='All', hits=0))
            log(c, 'system', 'Initialized workspace')

def signature(t, user, action, prev):
    return hmac.new((HOME / 'audit.key').read_bytes(), json.dumps([t, user, action, prev]).encode(), 'sha256').hexdigest()

def log(c, user, action):
    """Sign the new entry together with the signature of the previous entry."""
    last = c.execute('select signature from audit order by n desc limit 1').fetchone()
    prev = last[0] if last else ''
    t = time.time()
    c.execute('insert into audit(at,actor,action,prev,signature) values(?,?,?,?,?)', (t, user, action, prev, signature(t, user, action, prev)))

def verify(c):
    """Recompute the audit chain. The key must stay protected outside shared code."""
    prev = ''
    for r in c.execute('select * from audit order by n'):
        if r['prev'] != prev or signature(r['at'], r['actor'], r['action'], prev) != r['signature']:
            return False
        prev = r['signature']
    return True

def rows(c, k, v=None):
    query = 'select body from records where kind=?'
    return [json.loads(r[0]) for r in c.execute(query + (' and value=?' if v is not None else '') + ' order by rowid desc', (k, v) if v is not None else (k,))]

def get(c, k, i):
    r = c.execute('select body from records where kind=? and id=?', (k, i)).fetchone()
    if not r:
        raise ValueError('Record unavailable')
    return json.loads(r[0])

def save(c, k, x):
    """Keep the JSON record and its FTS5 search entry in the same transaction."""
    body = json.dumps(x, ensure_ascii=False)
    c.execute('insert into records values(?,?,?,?) on conflict(id) do update set body=excluded.body,value=excluded.value', (k, x['id'], x.get('value', ''), body))
    if k in ['ioc', 'event']:
        rid = c.execute('select rowid from records where id=?', (x['id'],)).fetchone()[0]
        c.execute('delete from search where rowid=?', (rid,))
        c.execute('insert into search(rowid,id,body) values(?,?,?)', (rid, x['id'], body))
    return x

def active(x):
    return x['status'] == 'Active' and (not x['expiry'] or x['expiry'] > time.time())

def evaluate(c, x, event=None):
    """Apply score and sighting thresholds. A direct event match always alerts the team."""
    if not active(x):
        return
    s = risk(x)['score']
    targets = set()
    if event:
        targets.add('All')
    for r in rows(c, 'rule'):
        if s >= r['minimum'] and x['hits'] >= r['hits'] and (not r['source'] or r['source'] in x['sources']) and (not r['category'] or r['category'].lower() == x['category'].lower()):
            targets.add(r['recipient'])
    for target in targets:
        if not event and any((a['recipient'] == target and a['state'] not in ['Resolved', 'Closed'] for a in rows(c, 'alert', x['value']))):
            continue
        save(c, 'alert', dict(id=uid(), value=x['value'], ioc=x['id'], at=time.time(), score=s, recipient=target, event=event['id'] if event else '', state='New', owner='', reason='Internal event match' if event else 'Risk rule matched'))

def correlate(c, x, e):
    """Link an event once, update the score inputs and annotate open cases."""
    if e['ioc']:
        return
    e['ioc'] = x['id']
    x['hits'] += 1
    x['modified'] = time.time()
    save(c, 'event', e)
    save(c, 'ioc', x)
    for i in rows(c, 'case', x['value']):
        if i['state'] != 'Resolved':
            i['timeline'].append(dict(at=time.time(), actor='system', text='Event on ' + e['host'] + ' • ' + e['context']))
            save(c, 'case', i)
    evaluate(c, x, e)

def event(c, data):
    """Use a stable event ID so a retry does not generate another sighting."""
    v = canonical(data['value'])[1]
    key = digest(data.get('external_id') or json.dumps([v, data['host'], data['context'], data.get('timestamp')]))
    if c.execute('select 1 from records where id=?', ('evt-' + key,)).fetchone():
        return 'Duplicate event ignored'
    e = save(c, 'event', dict(id='evt-' + key, value=v, at=time.time(), host=data['host'][:100], context=data['context'][:500], target=data.get('target', '')[:60], ioc=''))
    matches = rows(c, 'ioc', v)
    if matches:
        correlate(c, matches[0], e)
        return 'Matched indicator'
    return 'Event stored for future matches'

def ingest(c, items, source):
    """Merge source verdicts and check historical events for newly added intelligence."""
    count = merged = 0
    for a in items:
        t, v = canonical(a['value'])
        old = rows(c, 'ioc', v)
        now = time.time()
        x = old[0] if old else dict(id=uid(), type=t, value=v, first=now, seen=now, modified=now, category='Unclassified', origin='', hits=0, expiry=0, status='Active', tlp='CLEAR', tags='', technique='', notes='', sources={})
        verdict = {k: int(a.get(k) or 0) if k in a else 70 for k in ['confidence', 'reputation']}
        if any((not 0 <= n <= 100 for n in verdict.values())):
            raise ValueError('Expected a 0–100 rating')
        verdict.update(detail=str(a.get('detail', ''))[:200], observed=str(a.get('observed', ''))[:50])
        if t == 'domain' and a.get('registered_at'):
            from datetime import datetime
            registered = datetime.fromisoformat(a['registered_at'].replace('Z', '+00:00'))
            if registered.tzinfo is None:
                raise ValueError('Registration time requires a timezone')
            if 0 <= now - registered.timestamp() < 30 * 86400:
                verdict['detail'] = (verdict['detail'] + ' • registered within 30 days').strip(' •')
        if x['sources'].get(source) == verdict and (not a.get('category') or a['category'] == x['category']) and (not a.get('origin') or a['origin'] == x['origin']):
            continue
        x['sources'][source] = verdict
        x['modified'] = x['seen'] = now
        if a.get('category'):
            x['category'] = str(a['category'])[:80]
        if a.get('origin'):
            x['origin'] = str(a['origin'])[:60]
        save(c, 'ioc', x)
        for e in rows(c, 'event', v):
            correlate(c, x, e)
        evaluate(c, x)
        if old:
            merged += 1
        else:
            count += 1
    return dict(added=count, updated=merged)
