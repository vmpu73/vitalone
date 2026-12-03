"""VitalOne 웹훅 수신기 — 알림 연동 시험용 수신 endpoint.

    python3 receiver.py [--port 9000] [--secret S] [--token "Bearer abc"]

POST /hook   VitalOne 이 보내는 알림을 받는다. --secret 을 주면 X-VitalOne-Signature(HMAC-SHA256)를,
             --token 을 주면 Authorization 헤더를 확인하고 맞지 않으면 401 로 거부한다.
GET  /       받은 알림 목록(최근 200건, 새 것이 위). 화면의 Refresh 버튼으로 다시 읽는다.
GET  /events 받은 알림 JSON.
받은 알림은 received.jsonl 에 한 줄씩 남는다(파이썬 표준 라이브러리만 사용).
"""
import argparse, hashlib, hmac, html, json, os, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

A = argparse.ArgumentParser(); A.add_argument('--port', type=int, default=9000); A.add_argument('--secret', default=os.environ.get('HOOK_SECRET', ''))
A.add_argument('--token', default=os.environ.get('HOOK_TOKEN', '')); A.add_argument('--out', default='received.jsonl'); A.add_argument('--bind', default='0.0.0.0'); O = A.parse_args()
EV, LK = [], threading.Lock()
if os.path.exists(O.out):
    for l in open(O.out):
        try: EV.append(json.loads(l))
        except ValueError: pass


class H(BaseHTTPRequestHandler):
    def _send(self, code, body, ctype='application/json'):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header('Content-Type', ctype + '; charset=utf-8'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)

    def do_POST(self):
        if self.path != '/hook': return self._send(404, '{"error":"use POST /hook"}')
        n = int(self.headers.get('Content-Length') or 0); raw = self.rfile.read(min(n, 1 << 20)); chk = []
        if O.token:
            ok = hmac.compare_digest(self.headers.get('Authorization', ''), O.token); chk.append('token ' + ('OK' if ok else 'WRONG'))
            if not ok: return self._send(401, '{"error":"wrong Authorization header"}')
        if O.secret:
            want = 'sha256=' + hmac.new(O.secret.encode(), raw, hashlib.sha256).hexdigest(); ok = hmac.compare_digest(self.headers.get('X-VitalOne-Signature', ''), want)
            chk.append('signature ' + ('OK' if ok else 'WRONG'))
            if not ok: return self._send(401, '{"error":"signature does not match"}')
        try: body = json.loads(raw)
        except ValueError: body = {'raw': raw.decode('utf-8', 'replace')}
        e = {'received': time.strftime('%Y-%m-%d %H:%M:%S'), 'from': self.client_address[0], 'event': self.headers.get('X-VitalOne-Event', ''), 'checks': ', '.join(chk) or 'none configured', 'body': body}
        with LK:
            EV.append(e); del EV[:-500]
            with open(O.out, 'a') as f: f.write(json.dumps(e, ensure_ascii=False) + '\n')
        print('%s  %s  %s  %s' % (e['received'], e['from'], e['event'], (body.get('text') if isinstance(body, dict) else '')[:120]), flush=True)
        self._send(200, '{"ok":true}')

    def do_GET(self):
        if self.path == '/events': return self._send(200, json.dumps(EV[-200:][::-1], ensure_ascii=False))
        if self.path != '/': return self._send(404, 'not found', 'text/plain')
        rows = ''.join('<tr><td>%s</td><td>%s</td><td><b>%s</b></td><td>%s</td><td>%s</td><td>%s</td><td><details><summary>JSON</summary><pre>%s</pre></details></td></tr>' % (
            html.escape(e['received']), html.escape(e['from']), html.escape(str((e['body'] or {}).get('state', e['event']) if isinstance(e['body'], dict) else e['event'])),
            html.escape(str(((e['body'] or {}).get('object') or {}).get('name', '') if isinstance(e['body'], dict) and isinstance(e['body'].get('object'), dict) else '')),
            html.escape(str(e['body'].get('text', '') if isinstance(e['body'], dict) else '')), html.escape(e['checks']), html.escape(json.dumps(e['body'], ensure_ascii=False, indent=2))) for e in EV[-200:][::-1])
        page = '''<!doctype html><meta charset="utf-8"><title>Webhook receiver</title><style>body{font:14px system-ui;margin:24px;color:#1b2733}table{border-collapse:collapse;width:100%%}
td,th{border-bottom:1px solid #dde3e8;padding:6px 10px;text-align:left;vertical-align:top}th{background:#eef3f6}pre{margin:6px 0;font-size:12px}button{padding:6px 14px}</style>
<h1 style="font-size:20px">VitalOne webhook receiver</h1><p>POST endpoint: <code>http://&lt;this host&gt;:%d/hook</code> · signature check: %s · token check: %s · received: %d
 <button onclick="location.reload()">Refresh</button></p>
<table><tr><th>Received</th><th>From</th><th>State</th><th>Object</th><th>Text</th><th>Checks</th><th>Body</th></tr>%s</table>''' % (
            O.port, 'on' if O.secret else 'off', 'on' if O.token else 'off', len(EV), rows or '<tr><td colspan=7>Nothing received yet</td></tr>')
        self._send(200, page, 'text/html')

    def log_message(self, *a): pass


print('Listening on :%d  (POST /hook, GET /)' % O.port, flush=True)
ThreadingHTTPServer((O.bind, O.port), H).serve_forever()
