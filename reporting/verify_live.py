"""Local HTTP smoke check. Prints counts only, never credentials or evidence."""
import http.cookiejar
import json
import os
from datetime import datetime, timedelta
from urllib.error import HTTPError
from urllib.parse import urlencode
from urllib.request import build_opener, HTTPCookieProcessor, Request
from zoneinfo import ZoneInfo

client = build_opener(HTTPCookieProcessor(http.cookiejar.CookieJar()))
base = 'http://127.0.0.1:8090/api/'


def call(path, body=None, csrf=''):
    payload = None if body is None else json.dumps(body).encode()
    req = Request(base+path, data=payload, headers={'Content-Type':'application/json','X-CSRF-Token':csrf})
    with client.open(req, timeout=60) as r:
        return json.load(r)


try:
    call('registry')
    raise AssertionError('anonymous request accepted')
except HTTPError as exc:
    assert exc.code == 401
info = call('session')
result = call('login', {'email':os.environ['REPORT_ADMIN_EMAIL'], 'password':os.environ['REPORT_ADMIN_PASSWORD']}, info['csrf'])
csrf = result['csrf']
first = call('import-assets', {}, csrf)
second = call('import-assets', {}, csrf)
assert second['imported'] == 0, 'asset import must be idempotent'
registry = call('registry')
today = datetime.now(ZoneInfo('Asia/Damascus')).date()
query = urlencode({'start':str(today-timedelta(days=6)), 'end':str(today), 'category':'all'})
events = call('events?'+query)
print(json.dumps({'anonymous_denied':True,'login_ok':True,'imported':first['imported'],
    'assets':len(registry['assets']),'categories':len(registry['categories']),
    'unclassified_assets':sum(not a['category_ids'] for a in registry['assets']),
    'period_discoveries':events['count'],'with_evidence':sum(bool(e['evidence_count']) for e in events['events'])}))
