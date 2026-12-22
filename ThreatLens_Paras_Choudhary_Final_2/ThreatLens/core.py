"""Canonicalization, passive feed parsing and explainable scoring."""
import csv, io, json, ipaddress, re, time
from urllib.parse import urlsplit, urlunsplit
from datetime import datetime, timezone
TYPES = {'ip': 'ipv4-addr:value', 'domain': 'domain-name:value', 'url': 'url:value', 'md5': "file:hashes.'MD5'", 'sha1': "file:hashes.'SHA-1'", 'sha256': "file:hashes.'SHA-256'", 'email': 'email-addr:value'}

def domain(s):
    s = s.rstrip('.').encode('idna').decode().lower()
    if len(s) > 253 or '.' not in s or s.split('.')[-1].isdigit() or (not all((re.fullmatch('[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', p) for p in s.split('.')))):
        raise ValueError('Invalid domain')
    return s

def canonical(s):
    """Return a type and normalized lookup value. This function makes no network request."""
    s = s.strip()
    if not s or len(s) > 1500 or re.search('[\\s\\x00-\\x1f]', s):
        raise ValueError('Invalid indicator')
    try:
        return ('ip', str(ipaddress.ip_address(s)))
    except ValueError:
        pass
    if re.fullmatch('CVE-\\d{4}-\\d{4,}', s, re.I):
        return ('cve', s.upper())
    if len(s) in (32, 40, 64) and re.fullmatch('[a-f0-9]+', s, re.I):
        return ({32: 'md5', 40: 'sha1', 64: 'sha256'}[len(s)], s.lower())
    if '://' in s:
        u = urlsplit(s)
        if u.scheme not in ('http', 'https') or not u.hostname or u.username is not None:
            raise ValueError('Invalid URL')
        try:
            h = str(ipaddress.ip_address(u.hostname))
        except ValueError:
            h = domain(u.hostname)
        if ':' in h:
            h = '[' + h + ']'
        if u.port is not None and u.port != {'http': 80, 'https': 443}[u.scheme]:
            h += ':' + str(u.port)
        return ('url', urlunsplit((u.scheme, h, u.path or '/', u.query, '')))
    if '@' in s:
        a, b = s.split('@')
        if not a:
            raise ValueError('Invalid email')
        return ('email', a + '@' + domain(b))
    return ('domain', domain(s))

def parse(text):
    """Convert supported text, CSV, JSON or simple STIX records to rows for ingestion."""
    text = text.lstrip('\ufeff \r\n\t')
    if text.startswith(('[', '{')):
        data = json.loads(text)
        if isinstance(data, dict):
            if 'vulnerabilities' in data:
                return [dict(value=i['cveID'], category='Known exploited CVE') for i in data['vulnerabilities']]
            if data.get('type') == 'bundle':
                rows = []
                for i in data['objects']:
                    if i['type'] == 'vulnerability':
                        rows.append(dict(value=i['name']))
                    if i['type'] != 'indicator':
                        continue
                    m = re.fullmatch("\\[(.+?)\\s*=\\s*'(.+)'\\]", i['pattern'])
                    if not m or m[1] not in [*TYPES.values(), 'ipv6-addr:value']:
                        raise ValueError('Use simple STIX equality patterns')
                    rows.append(dict(value=re.sub('\\\\(.)', '\\1', m[2]), confidence=i.get('confidence', 70)))
                return rows
            data = [data]
        return [dict(value=i) if isinstance(i, str) else i for i in data]
    lines = [l for l in text.splitlines() if l.strip() and (not l.startswith('#'))]
    if lines and lines[0].split(',')[0].strip('"') == 'value':
        return list(csv.DictReader(lines))
    return [dict(value=l) for l in lines]

def risk(x, now=None):
    """Use the strongest two ratings, freshness and up to four internal matches."""
    if now is None:
        now = time.time()
    sources = list(x['sources'].values())
    if not sources:
        raise ValueError('An indicator needs at least one source')
    confidence = max(item['confidence'] for item in sources)
    reputation = max(item['reputation'] for item in sources)
    age_days = max(0, now - x['seen']) / 86400
    freshness = max(0, 100 - 8 * age_days)
    factors = {
        'confidence': 0.35 * confidence,
        'reputation': 0.25 * reputation,
        'recency': 0.20 * freshness,
        'sightings': 5 * min(4, x['hits']),
    }
    score = round(sum(factors.values()))
    if score >= 85:
        severity = 'Critical'
    elif score >= 70:
        severity = 'High'
    elif score >= 45:
        severity = 'Medium'
    else:
        severity = 'Low'
    return {
        'score': score,
        'severity': severity,
        'factors': {key: round(value, 2) for key, value in factors.items()},
    }

def stix(i):
    """Build a STIX object from one stored record after applying export policy."""
    stamp = lambda t: datetime.fromtimestamp(t, timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
    v = i['value']
    obj = dict(spec_version='2.1', created=stamp(i['first']), modified=stamp(i['modified']), name=v)
    if i['type'] == 'cve':
        return dict(obj, type='vulnerability', id='vulnerability--' + i['id'], external_references=[dict(source_name='cve', external_id=v)])
    path = 'ipv6-addr:value' if i['type'] == 'ip' and ':' in v else TYPES[i['type']]
    value = v.replace('\\', '\\\\').replace("'", "\\'")
    return dict(obj, type='indicator', id='indicator--' + i['id'], pattern=f"[{path} = '{value}']", pattern_type='stix', valid_from=obj['created'])
