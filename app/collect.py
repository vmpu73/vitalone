"""기간 수집 — 고른 객체를 정한 기간, 정한 간격으로 읽어 어플라이언스에 저장한다. 정한 시간이 되면 스스로 끝난다."""
import concurrent.futures as cf, csv, gzip, io, json, os, re, secrets, shutil, threading, time, zipfile
import cmpstate, inspect_
MAXOBJ, MAXDUR, MINIV, RUNS = 8, 3600, 10, 2
LOGF = {'edge': ('edgeroot', '/var/log/syslog'), 'host': ('host', '/var/log/vmkernel.log')}


class Collect:
    def __init__(self, store, fab, label):
        self.s, self.fab, self.label, self.run, self.lock = store, fab, label, {}, threading.Lock(); self.dir = os.path.join(store.root, 'collections'); os.makedirs(self.dir, exist_ok=True)
        store.q('create table if not exists coll(id text primary key, t real, who text, state text, exp real, doc text)')
        for r in store.q("select id from coll where state='running'"): store.q("update coll set state='interrupted' where id=?", r['id'])

    def p(self, i, n=''):
        if not re.match(r'^[0-9a-f]{10}$', str(i)): raise ValueError('Collection not found')
        return os.path.join(self.dir, i, n)

    def start(self, who, b):
        f = self.fab(); xs = [f.idx[i] for i in dict.fromkeys(b.get('ids') or []) if i in f.idx]; items = [k for k in ('live', 'state', 'log') if k in (b.get('items') or [])]
        dur, iv, sv, keep = int(b.get('dur') or 0), int(b.get('iv') or 0), int(b.get('sv') or 0), min(90 * 86400, max(3600, int(b.get('keep') or 86400)))
        if not xs: raise ValueError('Select the objects to collect from')
        if len(xs) > MAXOBJ: raise ValueError('Up to %d objects can be collected at once' % MAXOBJ)
        if not items: raise ValueError('Select what to collect')
        if not 60 <= dur <= MAXDUR: raise ValueError('The period must be 1 to %d minutes' % (MAXDUR // 60))
        if 'live' in items and not MINIV <= iv <= 300: raise ValueError('The interval must be %d to 300 seconds' % MINIV)
        if 'state' in items and sv and not 60 <= sv <= 3600: raise ValueError('State tables can be read every 1 to 60 minutes')
        with self.lock:
            if len(self.run) >= RUNS: raise ValueError('%d collections are already running. Wait until one ends or stop it' % RUNS)
            i = secrets.token_hex(5); os.makedirs(self.p(i)); d = {'id': i, 't': time.time(), 'who': who, 'name': str(b.get('name') or '')[:100] or time.strftime('%m-%d %H:%M'), 'objs': [{'id': x['id'], 'name': self.label(x), 'kind': x['kind']} for x in xs], 'items': items, 'dur': dur, 'iv': iv, 'sv': sv, 'guard': bool(b.get('guard', 1)), 'state': 'running', 'n': 0, 'err': {}, 'note': '', 'end': 0, 'calls': 0, 'states': [], 'stage': 'Starting', 'now': '', 'next': 0, 'last': {}}
            d['_stop'] = threading.Event(); self.run[i] = d
        self.s.q('insert into coll values(?,?,?,?,?,?)', i, d['t'], who, 'running', d['t'] + dur + keep, json.dumps(self.pub(d))); threading.Thread(target=self._go, args=(d, xs), daemon=True).start(); return i

    @staticmethod
    def pub(d): return {k: v for k, v in d.items() if not k.startswith('_') and (k != 'last' or d['state'] == 'running')}

    def _state(self, d, xs, tag):
        f, o = self.fab(), {}; tot = sum(1 + sum(c['kind'] in ('sr', 'lb') for c in x.get('children', [])) for x in xs if x['kind'] in ('edge', 'host')); d['stage'] = {'start': 'State at the start', 'end': 'State at the end'}.get(tag, 'State in between'); k0 = 0
        for x in xs:
            if d['_stop'].is_set() and tag != 'end': break
            if x['kind'] not in ('edge', 'host') or x['kind'] == 'host' and x.get('via') != 'ssh': continue
            for y in [x] + [c for c in x.get('children', []) if c['kind'] in ('sr', 'lb')][:40]:
                k0 += 1; d['now'] = '%s (%d of %d)' % (x['name'] if y is x else '%s / %s' % (x['name'], y['name']), k0, tot)
                for k, t, fn in inspect_.VIEWS.get(y['kind'], []):
                    if not cmpstate.wanted(y['kind'], k) or y['kind'] == 'sr' and k == 'bgp' and y.get('rtype') != 'T0' or y['kind'] == 'lb' and y.get('ha') != 'Active': continue
                    try: v = fn(f, y); d['calls'] += 1
                    except Exception as e: v = {'cols': ['Error'], 'rows': [[str(e)]]}
                    o['%s › %s%s' % (x['name'], '' if y is x else y['name'] + ' › ', t)] = {'kind': y['kind'], 'k': k, 'raw': v['raw'].splitlines()} if 'raw' in v else {'kind': y['kind'], 'k': k, 'cols': v['cols'], 'rows': [[c.get('v') if isinstance(c, dict) else c for c in w] for w in v['rows']]}
        if o:
            t = time.time(); n = 'state-%d.json.gz' % int(t)
            with gzip.open(self.p(d['id'], n), 'wt') as h: json.dump(o, h, ensure_ascii=False)
            d['states'].append([t, n, tag])

    def _go(self, d, xs):
        f, prev, bad, stop, end = self.fab(), {}, {}, d['_stop'], d['t'] + d['dur']; live = list(xs) if 'live' in d['items'] else []
        def one(x):
            try:
                g, c = f.sample(x); t = time.time(); o = {k: v for k, v in g.items() if isinstance(v, (int, float))}; q = prev.get(x['id'])
                if q and t > q[0]:
                    for k, v in c.items():
                        z = (v - q[1][k]) / (t - q[0]) if k in q[1] else -1
                        if z < 0: continue
                        n = {'rx_bytes': 'Rx Mbps', 'tx_bytes': 'Tx Mbps', 'rx_packets': 'Rx pps', 'tx_packets': 'Tx pps', 'drop': 'Drop pps'}.get(k) or k.split(':', 1)[-1] + ('/s' if k.startswith('d:') else '')
                        o[n] = z * 8e-6 if k.endswith('_bytes') or k.startswith('b:') else z
                prev[x['id']] = (t, c); bad[x['id']] = 0; return x, t, {k: round(v, 3) for k, v in o.items()}, ''
            except Exception as e: bad[x['id']] = bad.get(x['id'], 0) + 1; return x, time.time(), None, str(e) or type(e).__name__
        try:
            if 'state' in d['items']: self._state(d, xs, 'start')
            end = d['t1'] = time.time() + d['dur']      # 기간은 시작 상태를 읽은 다음부터 잰다
            ns = time.time() + d['sv'] if d['sv'] else 9e12; nx = time.time()
            with gzip.open(self.p(d['id'], 'live.jsonl.gz'), 'at') as h, cf.ThreadPoolExecutor(4) as p:
                while time.time() < end and not stop.is_set():
                    d['stage'], d['now'] = 'Live metrics', ''
                    if live:
                        for x, t, v, e in p.map(one, live):
                            d['calls'] += 1
                            if v is None: d['err'][self.label(x)] = e; continue
                            d['last'][x['id']] = [t, v]
                            h.write(json.dumps([round(t, 2), x['id'], v], ensure_ascii=False) + '\n')
                            hot = max([z for k, z in v.items() if re.match(r'Core \d+ %', k)] or [0])
                            if d['guard'] and x['kind'] == 'edge' and hot >= 90: d['note'] = 'Stopped by the safety limit: a datapath core of %s reached %.0f%%' % (x['name'], hot); d['_skip'] = 1; stop.set()
                        d['n'] += 1; h.flush(); g = [x for x in live if bad.get(x['id'], 0) >= 3]
                        if g: live = [x for x in live if x not in g]; d['note'] = 'No longer read after three failures: ' + ', '.join(self.label(x) for x in g)
                        if not live and d['items'] == ['live']: break
                    if time.time() >= ns and time.time() < end - 30: self._state(d, xs, 'mid'); ns += d['sv']
                    nx = max(nx + (d['iv'] or 10), time.time() + 1); d['next'] = nx; stop.wait(max(.5, min(nx, end, ns if d['sv'] else 9e12) - time.time()))
            if 'state' in d['items'] and time.time() - d['t'] > 5 and not d.get('_skip'): self._state(d, xs, 'end')
            if 'log' in d['items']:
                d['stage'] = 'Logs'
                for x in xs:
                    if x['kind'] not in LOGF: continue
                    k, path = LOGF[x['kind']]; d['now'] = x['name']
                    try:
                        with gzip.open(self.p(d['id'], 'log-%s.txt.gz' % re.sub(r'[^\w.-]', '_', x['name'])), 'wt') as h: h.write(self._log(f.ssh(k, x['ip']).run('tail -n 20000 %s' % path, timeout=60), d['t']))
                        d['calls'] += 1
                    except Exception as e: d['err'][x['name'] + ' log'] = str(e)
            d['state'] = 'stopped' if stop.is_set() else 'done'
        except Exception as e: d['state'], d['note'] = 'failed', str(e) or type(e).__name__
        d['end'] = time.time(); d['stage'] = d['now'] = ''; self.s.q('update coll set state=?, doc=? where id=?', d['state'], json.dumps(self.pub(d)), d['id']); self.run.pop(d['id'], None); self.s.audit(d['who'], 'collect.end', id=d['id'], state=d['state'], samples=d['n'])

    @staticmethod
    def _log(t, t0):
        a = time.strftime('%Y-%m-%dT%H:%M:%S', time.gmtime(t0 - 2)); o = []
        for l in t.splitlines():
            m = re.match(r'(?:<\d+>\d\s+)?(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)', l)
            if m and m.group(1) >= a: o.append(l)
        return '\n'.join(o[-20000:])

    def stop(self, i=None, skip=0):
        for d in [self.run[i]] if i in self.run else list(self.run.values()) if i is None else []:
            if skip: d['_skip'] = 1
            d['_stop'].set()

    def doc(self, i):
        if i in self.run: return self.pub(self.run[i])
        r = self.s.q('select doc,state,exp from coll where id=?', i)
        if not r: raise ValueError('Collection not found')
        return dict(json.loads(r[0]['doc']), state=r[0]['state'], exp=r[0]['exp'])

    def list(self): return [dict(self.pub(self.run[r['id']]) if r['id'] in self.run else dict(json.loads(r['doc']), state=r['state']), exp=r['exp'], size=sum(e.stat().st_size for e in os.scandir(self.p(r['id']))) if os.path.isdir(self.p(r['id'])) else 0) for r in self.s.q('select id,doc,state,exp from coll order by t desc limit 200')]

    def live(self, i):
        try:
            with gzip.open(self.p(i, 'live.jsonl.gz'), 'rt') as h:
                for l in h:
                    try: yield json.loads(l)
                    except ValueError: pass
        except (EOFError, FileNotFoundError): return

    def result(self, i):
        d = self.doc(i); nm = {o['id']: o['name'] for o in d['objs']}; S = {}
        for t, x, v in self.live(i):
            for k, z in v.items():
                s = S.setdefault((x, k), [0, 9e18, -9e18, 0, None, None]); s[0] += 1; s[1] = min(s[1], z); s[4] = t if z > s[2] else s[4]; s[2] = max(s[2], z); s[3] += z; s[5] = z
        ch = []
        for a, b in zip(d['states'], d['states'][1:]):
            A, B = (json.load(gzip.open(self.p(i, n), 'rt')) for n in (a[1], b[1])); q = cmpstate.diff(A, B, a[0], b[0]); ch += [dict(c, t0=a[0], t1=b[0]) for c in q['changes']]
        return dict(d, sum=[[nm.get(x, x), k, s[0], round(s[1], 2), round(s[3] / s[0], 2), round(s[2], 2), s[4], round(s[5], 2)] for (x, k), s in S.items()], changes=ch[:2000], logs=[n[4:-7] for n in sorted(os.listdir(self.p(i))) if n.startswith('log-')])

    def series(self, i, obj): return [[t, v] for t, x, v in self.live(i) if x == obj]

    def log(self, i, n):
        p = self.p(i, 'log-%s.txt.gz' % re.sub(r'[^\w.-]', '_', n))
        if not os.path.exists(p): raise ValueError('File not found')
        return gzip.open(p, 'rt').read()[-2000000:]

    def export(self, i, fm='xlsx'):
        """수집 한 건을 분석용으로: 개체마다 시계열 표(첫 열 시간, 메트릭마다 열) + 요약 + 변경. Excel 한 파일 또는 CSV zip(상태 표 · 로그 원문 포함)"""
        import xlsx
        r = self.result(i); nm = {o['id']: o['name'] for o in r['objs']}; iso = lambda t: time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t)) if t else ''
        z_ = time.strftime('%z'); tz = 'UTC%s:%s' % (z_[:3], z_[3:]); per = {}
        for t, x, o in self.live(i):
            d = per.setdefault(x, {'cols': [], 'rows': {}}); row = d['rows'].setdefault(int(round(t)), {})
            for k, v in o.items():
                if k not in d['cols']: d['cols'].append(k)
                row[k] = v
        data = [(nm.get(x, x), ['Time (%s)' % tz] + d['cols'], [[iso(t)] + [d['rows'][t].get(c, '') for c in d['cols']] for t in sorted(d['rows'])]) for x, d in per.items()]
        sh = ('Summary', ['Object', 'Metric', 'Samples', 'Lowest', 'Average', 'Highest', 'Highest at', 'Last'], [s_[:6] + [iso(s_[6]), s_[7]] for s_ in r['sum']])
        ch = ('Changes', ['Between', 'And', 'Severity', 'Device', 'Object', 'Type', 'Item', 'What changed', 'Before', 'After', 'Note'], [[iso(c['t0']), iso(c['t1']), c['sev'], c['dev'], c['obj'], c['cat'], c['item'], c['what'], c['a'], c['b'], c.get('why', '')] for c in r['changes']])
        if fm == 'xlsx': return xlsx.book([sh] + data + ([ch] if r['changes'] else []))
        def sheet(h, R): s_ = io.StringIO(); w = csv.writer(s_); w.writerow(h); w.writerows(R); return '\ufeff' + s_.getvalue()
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('summary.csv', sheet(sh[1], sh[2]))
            for n, h, R in data: z.writestr('values_%s.csv' % re.sub(r'[^\w.-]+', '_', n), sheet(h, R))
            z.writestr('changes.csv', sheet(ch[1], ch[2]))
            for t, n, tag in r['states']:
                for k, v in json.load(gzip.open(self.p(i, n), 'rt')).items(): z.writestr('state/%s-%s/%s.txt' % (time.strftime('%H%M%S', time.localtime(t)), tag, re.sub(r'[^\w .-]', '_', k)), '\n'.join(v['raw'] if 'raw' in v else ['\t'.join(map(str, w)) for w in [v.get('cols', [])] + v.get('rows', [])]))
            for n in r['logs']: z.writestr('log/%s.txt' % n, gzip.open(self.p(i, 'log-%s.txt.gz' % n), 'rt').read())
        return b.getvalue()

    def delete(self, ids):
        n = 0
        for i in ids:
            if i in self.run: continue
            shutil.rmtree(self.p(i), ignore_errors=True); self.s.q('delete from coll where id=?', i); n += 1
        return n

    def prune(self): return self.delete([r['id'] for r in self.s.q("select id from coll where exp<? and state!='running'", time.time())])
