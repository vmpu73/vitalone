"""알림: 개체 · 메트릭 조건을 서버가 판정하고 메일 · syslog · 웹훅으로 보낸다.
조건은 그 개체를 읽고 있는 동안(실시간 화면 · 보드 · 기간 수집) 판정한다. 아무도 보지 않을 때 감시하려면 기간 수집을 켠다."""
import hashlib, hmac, json, os, re, secrets, smtplib, socket, ssl, threading, time, urllib.error, urllib.request
from email.message import EmailMessage

OPS = {'>': lambda v, x: v > x, '<': lambda v, x: v < x, '>=': lambda v, x: v >= x, '<=': lambda v, x: v <= x}


class Alerts:
    def __init__(self, store, conf):
        """conf(): 발송 설정 {'smtp': {...}, 'syslog': {...}, 'webhook': {...}}"""
        self.s, self.conf, self.lock, self.st, self._r = store, conf, threading.Lock(), {}, None
        store.q('create table if not exists arule(id text primary key, obj text, name text, metric text, op text, val real, hold integer, who text, t real, enabled integer)')
        store.q('create table if not exists aevent(id integer primary key autoincrement, t real, rule text, obj text, name text, metric text, op text, val real, value real, state text, sent text)')
        # 1.4.1: Edge 코어 지표 이름 변경(Core N % → DPDK core N %) — 저장된 조건을 새 이름으로
        for x in store.q("select id, metric from arule where metric like 'Core %' or metric like 'slowpath Core %' or metric='@Datapath core'"):
            m = x['metric']; m = '@DPDK core' if m == '@Datapath core' else re.sub(r'^Core (\d+) %$', r'DPDK core \1 %', re.sub(r'^slowpath Core (\d+) pps$', r'DPDK core \1 slowpath pps', m))
            store.q('update arule set metric=? where id=?', m, x['id'])

    # ── 조건
    def rules(self):
        if self._r is None: self._r = self.s.q('select * from arule order by t')
        return self._r

    def add(self, who, obj, name, metric, op, val, hold):
        if op not in OPS: raise ValueError('Condition must be one of > < >= <=')
        i = secrets.token_hex(5); self.s.q('insert into arule values(?,?,?,?,?,?,?,?,?,?)', i, str(obj), str(name)[:200], str(metric)[:200], op, float(val), max(0, min(3600, int(hold or 0))), who, time.time(), 1); self._r = None; return i

    def delete(self, i): self.s.q('delete from arule where id=?', i); self.st.pop(i, None); self._r = None

    def enable(self, i, on): self.s.q('update arule set enabled=? where id=?', 1 if on else 0, i); self.st.pop(i, None); self._r = None

    def active(self, stale=120):
        self.sweep(stale); return {i: z for i, z in self.st.items() if z.get('on')}

    def sweep(self, stale=120):
        """켜진 알림의 개체를 더 읽지 않으면(실시간 화면 · 보드 · 수집이 끝남) 한 번 기록하고 끈다"""
        now = time.time(); R = {r['id']: r for r in self.rules()}
        for i, z in list(self.st.items()):
            if z.get('on') and now - z.get('t', 0) >= stale:
                z['on'], z['since'] = False, None
                r = R.get(i)
                if r: self._event(r, now, z.get('v') if isinstance(z.get('v'), (int, float)) else 0, 'unread')

    def now(self, i, stale=120):
        z = self.st.get(i) or {}
        return z.get('v') if time.time() - z.get('t', 0) < stale else None

    def events(self, n=500): return self.s.q('select * from aevent order by t desc limit ?', n)

    # ── 판정: 값이 들어올 때마다(그 개체를 읽는 곳에서 부른다)
    def feed(self, obj, t, values):
        for r in [r for r in self.rules() if r['obj'] == obj and r['enabled']]:
            if r['metric'].startswith('@'):
                from collect import mgroup
                g = [z for k, z in values.items() if isinstance(z, (int, float)) and mgroup(k) == r['metric'][1:]]
                v = (max(g) if r['op'] in ('>', '>=') else min(g)) if g else None
            else: v = values.get(r['metric'])
            if not isinstance(v, (int, float)): continue
            z = self.st.setdefault(r['id'], {'since': None, 'on': False, 'v': None}); z['v'] = v; z['t'] = time.time(); hit = OPS[r['op']](v, r['val'])
            if hit:
                z['since'] = z['since'] or t
                if not z['on'] and t - z['since'] >= r['hold']: z['on'] = True; self._event(r, t, v, 'fired')
            else:
                if z['on']: self._event(r, t, v, 'cleared')
                z['since'], z['on'] = None, False

    def _event(self, r, t, v, state):
        self.s.q('insert into aevent(t,rule,obj,name,metric,op,val,value,state,sent) values(?,?,?,?,?,?,?,?,?,?)', t, r['id'], r['obj'], r['name'], r['metric'], r['op'], r['val'], v, state, 'Sending')
        eid = self.s.q('select max(id) i from aevent where t=? and rule=? and obj=? and state=?', t, r['id'], r['obj'], state)[0]['i']      # 같은 순간 다른 알림이 들어와도 자기 행을 찾는다
        threading.Thread(target=self._send_bg, args=(eid, dict(r), t, v, state), daemon=True).start()

    def _send_bg(self, eid, r, t, v, state):
        res = self.send(self.text(r, t, v, state), r, state, {'id': eid, 't': t, 'value': v})
        self.s.q('update aevent set sent=? where id=?', res or 'No delivery is set up (Administration › Settings › Alert delivery)', eid)

    @staticmethod
    def text(r, t, v, state):
        when = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t)); z = time.strftime('%z')
        head = {'fired': 'ALERT', 'cleared': 'CLEARED', 'unread': 'NO LONGER READ'}.get(state, state.upper())
        if state == 'unread': return '%s %s · %s %s %s (last value %s). Nobody is reading this object any more, so the condition is no longer checked. %s UTC%s:%s' % (head, r['name'], r['metric'], r['op'], r['val'], round(v, 3), when, z[:3], z[3:])
        return '%s %s · %s %s %s (now %s) at %s UTC%s:%s%s' % (head, r['name'], r['metric'], r['op'], r['val'], round(v, 3), when, z[:3], z[3:], (', held for %d s' % r['hold']) if state == 'fired' and r['hold'] else '')

    # ── 발송
    def send(self, text, r=None, state='test', ev=None, only=None):
        c = self.conf() or {}; out = []
        m = c.get('smtp') or {}
        if m.get('host') and m.get('to') and only in (None, 'smtp'):
            try:
                e = EmailMessage(); e['Subject'] = 'VitalOne: ' + text[:150]; e['From'] = m.get('from') or 'vitalone@localhost'; e['To'] = ', '.join(x.strip() for x in str(m['to']).replace(';', ',').split(',') if x.strip()); e.set_content(text + '\n\nSent by VitalOne. The rule is checked while the object is being read (live view, board or collection).')
                sec, port = m.get('security', 'starttls'), int(m.get('port') or (465 if m.get('security') == 'ssl' else 25))
                S = smtplib.SMTP_SSL(m['host'], port, timeout=15, context=ssl.create_default_context()) if sec == 'ssl' else smtplib.SMTP(m['host'], port, timeout=15)
                with S:
                    if sec == 'starttls': S.starttls(context=ssl.create_default_context())
                    if m.get('user'): S.login(m['user'], m.get('password', ''))
                    S.send_message(e)
                out.append('Email sent')
            except Exception as x: out.append('Email failed: %s' % (str(x)[:120] or type(x).__name__))
        y = c.get('syslog') or {}
        if y.get('host') and only in (None, 'syslog'):
            try:
                pri = '<%d>' % (8 * 16 + (2 if state == 'fired' else 5 if state in ('cleared', 'unread') else 6))
                msg = '%s1 %s %s VitalOne - alert - %s' % (pri, time.strftime('%Y-%m-%dT%H:%M:%S%z'), socket.gethostname(), text)
                port = int(y.get('port') or 514)
                if y.get('proto') == 'tcp':
                    with socket.create_connection((y['host'], port), timeout=10) as k: k.sendall((msg + '\n').encode())
                else:
                    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as k: k.sendto(msg.encode(), (y['host'], port))
                out.append('Syslog sent')
            except Exception as x: out.append('Syslog failed: %s' % (str(x)[:120] or type(x).__name__))
        w = c.get('webhook') or {}
        if w.get('url') and only in (None, 'webhook'): out.append(self.hook(w, text, r, state, ev))
        return ' · '.join(out)

    # ── 웹훅: 형식(JSON · Slack · Teams), 인증 헤더, HMAC 서명, 재시도
    @staticmethod
    def payload(w, text, r, state, ev):
        r, ev = r or {}, ev or {}; t = ev.get('t') or time.time(); host = socket.gethostname()
        base = (w.get('link') or '').rstrip('/') or 'https://%s' % host
        link = '%s/#obj/%s/live' % (base, r['obj']) if r.get('obj') else base + '/#alerts'
        sev = {'fired': 'critical', 'cleared': 'ok', 'unread': 'warning', 'test': 'info'}.get(state, 'info')
        title = {'fired': 'Alert fired', 'cleared': 'Alert cleared', 'unread': 'Alert no longer read', 'test': 'Test message'}.get(state, state)
        fmt = w.get('format') or 'json'
        if fmt == 'slack': return {'text': '%s: %s <%s|Open in VitalOne>' % (title, text, link)}
        if fmt == 'teams':
            return {'@type': 'MessageCard', '@context': 'https://schema.org/extensions', 'summary': 'VitalOne ' + title, 'themeColor': {'critical': 'C0392B', 'ok': '2F8F5B', 'warning': 'D68910'}.get(sev, '1B3A5C'),
                    'title': 'VitalOne · ' + title, 'text': text, 'potentialAction': [{'@type': 'OpenUri', 'name': 'Open in VitalOne', 'targets': [{'os': 'default', 'uri': link}]}]}
        return {'source': 'VitalOne', 'appliance': host, 'event_id': ev.get('id') or 'test-%d' % int(t), 'time': time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t)),
                'state': state, 'severity': sev, 'title': title, 'text': text, 'url': link,
                'rule': {'id': r.get('id'), 'metric': r.get('metric'), 'condition': r.get('op'), 'threshold': r.get('val'), 'hold_s': r.get('hold')} if r else None,
                'object': {'id': r.get('obj'), 'name': r.get('name')} if r else None, 'value': ev.get('value')}

    def hook(self, w, text, r, state, ev):
        body = json.dumps(self.payload(w, text, r, state, ev), ensure_ascii=False).encode()
        h = {'Content-Type': 'application/json; charset=utf-8', 'User-Agent': 'VitalOne-Webhook/1.4', 'X-VitalOne-Event': state}
        if w.get('header') and w.get('token'): h[w['header']] = w['token']
        if w.get('secret'): h['X-VitalOne-Signature'] = 'sha256=' + hmac.new(w['secret'].encode(), body, hashlib.sha256).hexdigest()
        ctx = ssl.create_default_context()
        if w.get('insecure'): ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE
        last = ''
        for n, wait in enumerate((0, 2, 5)):          # 네트워크 오류 · 5xx 는 두 번 더 보낸다
            time.sleep(wait)
            try:
                with urllib.request.urlopen(urllib.request.Request(w['url'], body, h), timeout=15, context=ctx) as x: return 'Webhook sent (HTTP %d%s)' % (x.status, ', try %d' % (n + 1) if n else '')
            except urllib.error.HTTPError as x:
                last = 'HTTP %d %s' % (x.code, x.reason)
                if x.code < 500: break
            except Exception as x: last = str(getattr(x, 'reason', '') or x)[:120] or type(x).__name__
        return 'Webhook failed: %s' % last

