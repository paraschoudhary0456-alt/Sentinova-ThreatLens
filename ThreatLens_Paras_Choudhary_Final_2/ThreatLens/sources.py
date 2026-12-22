"""Read trusted local feeds or fixed HTTPS intelligence providers. Never fetch an IOC."""
import os, time, asyncio, hashlib, ipaddress
from urllib.parse import urlsplit, quote
import httpx
from core import parse, canonical
from store import ROOT, db, log, save, ingest, rows
FEEDS = {'Network': ('network.csv', 60), 'DNS': ('dns.json', 90), 'Web': ('web.txt', 120), 'Endpoint': ('endpoint.json', 150), 'Mail': ('mail.csv', 180), 'Advisories': ('advisories.json', 210), 'CISA KEV': ('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 86400), 'OpenPhish': ('https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt', 43200), 'Feodo Tracker': ('https://feodotracker.abuse.ch/downloads/ipblocklist.txt', 900)}

def configure():
    with db(True) as c:
        existing = {f['id'] for f in rows(c, 'feed')}
        for name, (path, seconds) in FEEDS.items():
            if name in existing:
                continue
            remote = path.startswith('https:')
            save(c, 'feed', dict(id=name, remote=remote, enabled=not remote and os.getenv('EMPTY_START') != '1', seconds=seconds, last=0, result='Waiting', snapshot=''))
            log(c, 'system', 'Configured ' + name)

def fetch(url, **kwargs):
    """Contact only configured providers. Limit the response and reject redirects."""
    with httpx.stream('GET', url, timeout=12, follow_redirects=False, **kwargs) as r:
        r.raise_for_status()
        buf = bytearray()
        for b in r.iter_bytes():
            buf.extend(b)
            if len(buf) > 16000000:
                raise ValueError('Feed too large')
        return buf.decode('utf-8-sig')

def poll(name, force=False):
    """Skip unchanged snapshots and keep successful updates atomic."""
    with db() as c:
        f = next((x for x in rows(c, 'feed') if x['id'] == name))
    if not f['enabled'] or (not force and f['last'] + f['seconds'] > time.time()):
        return
    path = FEEDS[name][0]
    try:
        raw = fetch(path) if f['remote'] else (ROOT / 'feeds' / path).read_text()
        fingerprint = hashlib.sha256(raw.encode()).hexdigest()
        items = parse(raw) if fingerprint != f['snapshot'] else []
        if name == 'OpenPhish':
            clean = []
            for a in items:
                try:
                    canonical(a['value'])
                except ValueError:
                    continue
                clean.append(a)
            if items and (not clean):
                raise ValueError('No usable records')
            items = clean
            for a in list(items):
                a.update(category='Phishing', confidence=94, reputation=92)
                host = urlsplit(a['value']).hostname
                if host:
                    items.append(dict(a, value=host))
        if name == 'Feodo Tracker':
            for a in items:
                a.update(category='Botnet', confidence=95, reputation=94)
        if name == 'CISA KEV':
            for a in items:
                a.update(confidence=100, reputation=98)
        with db(True) as c:
            latest = next((x for x in rows(c, 'feed') if x['id'] == name))
            if not latest['enabled']:
                return
            result = ingest(c, items, name)
            message = f"{result['added']} added · {result['updated']} updated" if items else 'No changes'
            latest.update(last=time.time(), result=message, snapshot=fingerprint)
            save(c, 'feed', latest)
            log(c, 'scheduler', name + ' • ' + message)
    except Exception as exc:
        with db(True) as c:
            latest = next((x for x in rows(c, 'feed') if x['id'] == name))
            latest.update(last=time.time(), result='Failed • ' + type(exc).__name__)
            save(c, 'feed', latest)
            log(c, 'scheduler', name + ' • ' + latest['result'])

async def worker(name):
    """Run one independent schedule without blocking the async request loop."""
    while True:
        await asyncio.to_thread(poll, name)
        await asyncio.sleep(8)

def enrich(x):
    """Get passive reputation metadata from configured providers after authorization."""
    import json
    v = x['value']
    t = x['type']
    out = {}
    errors = []
    if t == 'ip' and (not ipaddress.ip_address(v).is_global):
        raise ValueError('Only public IPs can be sent to providers')
    if t == 'ip' and os.getenv('ABUSEIPDB_KEY'):
        try:
            data = json.loads(fetch('https://api.abuseipdb.com/api/v2/check', params={'ipAddress': v}, headers={'Key': os.environ['ABUSEIPDB_KEY'], 'Accept': 'application/json'}))['data']
            n = int(data['abuseConfidenceScore'])
            out['AbuseIPDB'] = dict(value=v, confidence=n, reputation=n, detail=f'Abuse confidence {n}%')
        except Exception:
            errors.append('AbuseIPDB')
    collection = {'ip': 'ip_addresses', 'domain': 'domains', 'md5': 'files', 'sha1': 'files', 'sha256': 'files'}.get(t)
    if collection and os.getenv('VT_KEY'):
        try:
            attr = json.loads(fetch('https://www.virustotal.com/api/v3/' + collection + '/' + quote(v, safe=''), headers={'x-apikey': os.environ['VT_KEY']}))['data']['attributes']
            stats = attr['last_analysis_stats']
            total = sum(stats.values())
            n = stats['malicious']
            label = f'{n}/{total} malicious verdicts'
            if t == 'domain' and attr.get('creation_date') and (0 <= time.time() - attr['creation_date'] < 30 * 86400):
                label += ' • registered within 30 days'
            out['VirusTotal'] = dict(value=v, confidence=min(100, n * 20), reputation=min(100, n * 20), detail=label)
        except Exception:
            errors.append('VirusTotal')
    if not out:
        raise ValueError('Provider unavailable: ' + ', '.join(errors) if errors else 'No applicable provider key configured')
    return (out, errors)
