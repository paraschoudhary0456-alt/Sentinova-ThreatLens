import os, secrets
import uvicorn
from store import init, db, create_user, log
from sources import configure, poll, FEEDS
if __name__ == '__main__':
    init()
    with db(True) as c:
        if not c.execute('select 1 from users').fetchone():
            p = secrets.token_urlsafe(18)
            create_user(c, 'admin', p, 'Administrator')
            log(c, 'system', 'Created initial administrator')
            print('First login - admin  Password (save now):', p, flush=True)
    configure()
    for name, (path, _) in FEEDS.items():
        if not path.startswith('https:'):
            poll(name)
    port = int(os.getenv('PORT', '8000'))
    print('Open http://127.0.0.1:' + str(port), flush=True)
    uvicorn.run('server:app', host='0.0.0.0' if os.getenv('CONTAINER') == '1' else '127.0.0.1', port=port)
