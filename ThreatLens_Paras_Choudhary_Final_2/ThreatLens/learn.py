"""Run one small experiment at a time. Each database is discarded after the test."""
import sys
import os
import tempfile
from pathlib import Path

def run(step):
    from core import canonical, risk, parse
    if step == 1:
        print(canonical("Login.Example."))
        print(canonical("HTTPS://Example.org:443/Order?id=7#tab"))
        assert canonical("Login.Example.") == ("domain", "login.example")
        assert canonical("HTTPS://Example.org:443/Order?id=7#tab")[1] == "https://example.org/Order?id=7"
        assert parse('value,confidence\nlogin.example,80')[0]['value'] == 'login.example'
        return
    if step == 2:
        # Set a fixed timestamp so every learner sees the same result.
        item = {"seen": 0, "hits": 1, "sources": {"DNS": {"confidence": 80, "reputation": 80}}}
        for days, hits, expected in [(0, 1, 73), (5, 1, 65), (0, 4, 88), (0, 9, 88)]:
            item["hits"] = hits
            result = risk(item, now=days * 86400)
            print(days, "days,", hits, "hits ->", result["score"], result["severity"])
            assert result["score"] == expected
        return
    from store import init, db, ingest, event, rows, create_user, log, verify
    init()
    if step == 3:
        with db(True) as connection:
            for source, value in [('DNS', 'LOGIN.example'), ('Mail', 'login.example.'), ('Mail', 'login.example.')]:
                print(ingest(connection, [{"value": value}], source))
            items = rows(connection, 'ioc')
            assert len(items) == 1 and len(items[0]['sources']) == 2
            print('1 indicator, 2 sources')
    elif step == 4:
        observation = dict(value="192.0.2.42", host="LAB-01", context="Training", external_id="A01")
        with db(True) as connection:
            print(event(connection, observation))
            ingest(connection, [{"value": observation["value"]}], "Network")
            print(event(connection, observation))
            assert rows(connection, "ioc")[0]["hits"] == 1
            assert len(rows(connection, "alert")) == 1
            log(connection, "lab", "Tested matching")
            assert verify(connection)
            print('1 sighting, 1 alert, audit chain verified')
    elif step == 5:
        import sources
        os.environ['EMPTY_START'] = '0'
        sources.configure()
        for name, (path, interval) in sources.FEEDS.items():
            if not path.startswith('https:'):
                sources.poll(name, force=True)
        with db() as connection:
            records = rows(connection, 'ioc')
            print(len(records), 'unique indicators')
            assert len(records) == 13
    elif step == 6:
        from fastapi.testclient import TestClient
        from server import app
        import secrets
        password = secrets.token_urlsafe(24)
        with db(True) as connection:
            create_user(connection, 'viewer', password, 'Executive')
        with TestClient(app) as client:
            path = '/api/v1/'
            codes = [client.get(path+'state').status_code]
            client.post(path+'login', json={'name':'viewer','password':password}).raise_for_status()
            codes.append(client.get(path+'state').status_code)
            codes.append(client.post(path+'event',json={}).status_code)
            print('Before login, signed in, restricted write:', codes)
            assert codes == [401, 200, 403]
    else:
        raise SystemExit('Choose a number from 1 through 6.')

if __name__ == '__main__':
    if len(sys.argv) != 2 or sys.argv[1] not in list('123456'):
        raise SystemExit('Usage: python learn.py 1  (choose 1 through 6)')
    with tempfile.TemporaryDirectory() as scratch:
        os.environ['THREATLENS_HOME'] = scratch
        run(int(sys.argv[1]))
    print('PASS')
