"""기간 수집 — 고른 객체를 정한 기간, 정한 간격으로 읽어 어플라이언스에 저장한다. 정한 시간이 되면 스스로 끝난다."""
import concurrent.futures as cf, csv, gzip, io, json, os, re, secrets, shutil, threading, time, zipfile
import cmpstate, inspect_
MAXOBJ, MAXDUR, MINIV, RUNS = 12, 86400, 5, 4
LOGF = {'edge': ('edgeroot', '/var/log/syslog'), 'host': ('host', '/var/log/vmkernel.log')}


UNIT = [(r'slowpath pps$', 'slowpath', 'pps'), (r'%$', 'Utilization', '%'), (r'Mbps$', 'Throughput', 'Mbps'), (r'ms$', 'Latency', 'ms'), (r'(?i)drop|shortage|full|error', 'Drops', 'packets/s'), (r'pps$', 'Packets', 'pps'), (r'(CPS|RPS)$', 'New connections · Requests', '/s'), (r'half-open', 'GFW half-open', ''), (r'GFW connections', 'GFW connections', ''), (r'sessions', 'Current sessions', '')]


NSUF = ('Current sessions', 'CPS', 'RPS', 'Rx pps', 'Tx pps', 'Rx Mbps', 'Tx Mbps', 'Drop pps')      # devices.sample: '<VS · 포트 이름> <메트릭>'
BENIGN = r'(?i)ipv6|dst_unsupported|proto_unsupported'      # IPv4 전용 업링크의 IPv6 ND · RA 등: 설계상 버리는 패킷


def metric(k):
    """열(메트릭) 이름에서 개체 이름(LB VS · 포트 · 라우터 · 마운트)을 떼고 메트릭 부분만. 이름에 든 'full' · 'miss' · 'error'가 규칙에 걸리지 않게 한다"""
    m = re.match(r'^(GFW (?:connections|half-open)) ', k)
    if m: return m.group(1)
    if re.match(r'^Disk .* %$', k): return 'Disk %'
    return next((s for s in NSUF if k.endswith(' ' + s)), k)


def pct_lim(c):
    """사용률(%) 메트릭별 (경고, 위험) 기준"""
    if 'Ready' in c: return 5, 10
    if c.startswith('DPDK core'): return 70, 90
    if c.startswith('Memory used'): return 90, 95
    if re.match(r'(?i)^Disk', c): return 80, 90
    return 90, 95


def mgroup(k):
    """메트릭 이름 → 화면의 묶음 이름(app.js group 과 같은 규칙). '@묶음'으로 고른 것을 풀 때 쓴다. 규칙은 개체 이름을 뗀 메트릭 부분에만 건다"""
    t, u, m = 'Other', '', metric(k)
    for rx, tt, uu in UNIT:
        if re.search(rx, m): t, u = tt, uu; break
    if u == '%': t = 'Service core' if 'Service core' in k else 'DPDK core' if re.match(r'^DPDK core', k) else 'Disk' if re.match(r'(?i)^Disk', k) else 'CPU · Memory'
    return t


def findings(per, nm, iso):
    """'Findings' 표의 값 부분: 개체별 시계열 {x: {'cols', 'rows': {t: {열: 값}}}} → [심각도, 개체, 항목, 내용, 시각]. 규칙은 개체 이름을 뗀 메트릭 부분에만 건다"""
    F = []
    for x, d in per.items():
        ms = {metric(c) for c in d['cols']}
        for c in d['cols']:
            v = [(t, d['rows'][t][c]) for t in sorted(d['rows']) if isinstance(d['rows'][t].get(c), (int, float))]
            if not v: continue
            m = metric(c); mx = max(v, key=lambda z: z[1]); first = next((t for t, z in v if z > 0), None)
            if re.search(r'(?i)drop|error|miss|crc|shortage|full', m) and mx[1] > 0:
                tot = re.match(r'^drop (rx|tx)_drops/s$', m)      # 합계 카운터: 세부 카운터(rx_drop_*)가 함께 있으면 세부만 본다(두 번 세지 않는다)
                if tot and any(z.startswith('drop %s_drop_' % tot.group(1)) for z in ms): continue
                if re.search(BENIGN, m): F.append(['Info', nm.get(x, x), c, 'Dropped by design (IPv6 or unsupported destination or protocol, such as IPv6 neighbor discovery on an IPv4-only uplink): up to %s at %s. Usually harmless' % (mx[1], iso(mx[0])[11:]), iso(first)])
                else: F.append(['Warning', nm.get(x, x), c, 'Drops or errors during the window: up to %s at %s, first seen %s' % (mx[1], iso(mx[0])[11:], iso(first)[11:]), iso(first)])
            elif m == 'GFW half-open':      # 몇 개는 평소에도 있다. 기간 동안 크게 늘었을 때만
                a = v[0][1]
                if mx[1] >= 100 and mx[1] - a >= 100: F.append(['Warning', nm.get(x, x), c, 'Half-open connections rose from %s to %s (highest at %s). Check the top source addresses in the gateway firewall sessions' % (a, mx[1], iso(mx[0])[11:]), iso(mx[0])])
            elif c.endswith('%'):
                w, b = pct_lim(c)
                if mx[1] >= w: F.append(['Critical' if mx[1] >= b else 'Warning', nm.get(x, x), c, 'Reached %s%% at %s (warning from %s%%, critical from %s%%)%s' % (round(mx[1], 1), iso(mx[0])[11:], w, b, '. Readings run on the service cores, so compare with the level outside the collection' if 'service core' in c.lower() else ''), iso(mx[0])])
    return F


def mwant(k, sel):
    return not sel or k in sel or '@' + mgroup(k) in sel or ('@Drops' in sel and mgroup(k) == 'Drops')


class Collect:
    def __init__(self, store, fab, label):
        self.on_value = None; self.s, self.fab, self.label, self.run, self.lock = store, fab, label, {}, threading.Lock(); self.dir = os.path.join(store.root, 'collections'); os.makedirs(self.dir, exist_ok=True)
        store.q('create table if not exists coll(id text primary key, t real, who text, state text, exp real, doc text)')
        self.resume = []      # 재시작 전 실행 중이던 수집: 남은 기간이 있으면 이어 간다(resume_pending)
        for r in store.q("select id,doc from coll where state='running'"):
            try: d = json.loads(r['doc'])
            except ValueError: d = {}
            if d and d.get('t', 0) + d.get('dur', 0) > time.time() + 30: self.resume.append(d)
            else: store.q("update coll set state='interrupted' where id=?", r['id'])

    def resume_pending(self):
        f = self.fab()
        for d in self.resume:
            xs = [f.idx[o['id']] for o in d.get('objs', []) if o['id'] in f.idx]
            if not xs: self.s.q("update coll set state='interrupted' where id=?", d['id']); continue
            d.update(state='running', note='Continued after the appliance restarted', _stop=threading.Event(), _resume=1, _rem=int(d['t'] + d['dur'] - time.time())); d.setdefault('err', {}); d.setdefault('last', {}); d.setdefault('states', [])
            with self.lock: self.run[d['id']] = d
            threading.Thread(target=self._go, args=(d, xs), daemon=True).start()
        self.resume = []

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
            i = secrets.token_hex(5); os.makedirs(self.p(i)); d = {'id': i, 't': time.time(), 'who': who, 'name': str(b.get('name') or '')[:100] or '%s %s' % (', '.join(x.get('name', '') for x in xs[:2]) + (' +%d' % (len(xs) - 2) if len(xs) > 2 else ''), time.strftime('%m-%d %H:%M')), 'objs': [{'id': x['id'], 'name': self.label(x), 'kind': x['kind']} for x in xs], 'items': items, 'dur': dur, 'iv': iv, 'sv': sv, 'guard': bool(b.get('guard', 1)), 'm': {str(k): [str(z) for z in v][:400] for k, v in (b.get('m') or {}).items() if isinstance(v, list)}, 'state': 'running', 'n': 0, 'err': {}, 'note': '', 'end': 0, 'calls': 0, 'states': [], 'stage': 'Starting', 'now': '', 'next': 0, 'last': {}}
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
                    try: v = fn(f.of(y) if hasattr(f, 'of') else f, y); d['calls'] += 1
                    except Exception as e: v = {'cols': ['Error'], 'rows': [[str(e)]]}
                    o['%s › %s%s' % (x['name'], '' if y is x else y['name'] + ' › ', t)] = {'kind': y['kind'], 'k': k, 'raw': v['raw'].splitlines()} if 'raw' in v else {'kind': y['kind'], 'k': k, 'cols': v['cols'], 'rows': [[c.get('v') if isinstance(c, dict) else c for c in w] for w in v['rows']]}
        if o:
            t = time.time(); n = 'state-%d.json.gz' % int(t)
            with gzip.open(self.p(d['id'], n), 'wt') as h: json.dump(o, h, ensure_ascii=False)
            d['states'].append([t, n, tag])

    def _go(self, d, xs):
        f, prev, bad, vts, stop, end = self.fab(), {}, {}, {}, d['_stop'], d['t'] + d['dur']; live = list(xs) if 'live' in d['items'] else []
        def one(x, ts):      # ts = 이 회차의 예정 시각(읽기 전). 'All values' 표는 이 시각으로 칸을 정한다(읽는 데 걸린 시간 때문에 칸이 밀리지 않게)
            try:
                g, c = f.sample(x); t = time.time(); vt = g.pop('_vt', None); bad[x['id']] = 0
                if vt and vt == vts.get(x['id']): return x, t, ts, None, None      # vCenter가 새 20초 값을 아직 만들지 않았다: 같은 값을 다시 기록하지 않는다
                vts[x['id']] = vt; o = {k: v for k, v in g.items() if isinstance(v, (int, float))}; q = prev.get(x['id'])
                if q and t > q[0]:
                    for k, v in c.items():      # 이름 · 규칙은 실시간 조회(server.py poller)와 같다: 알림 규칙이 양쪽에서 같은 이름으로 걸린다
                        z = (v - q[1][k]) / (t - q[0]) if k in q[1] else -1
                        if z < 0: continue
                        if k.startswith('d:'):
                            if z > 0 or not k.startswith(('d:rx_', 'd:tx_')): o['drop %s/s' % k[2:]] = z
                            continue
                        n = {'rx_bytes': 'Rx Mbps', 'tx_bytes': 'Tx Mbps', 'rx_packets': 'Rx pps', 'tx_packets': 'Tx pps', 'drop': 'Drop pps'}.get(k) or k.split(':', 1)[-1]
                        o[n] = z * 8e-6 if k.endswith('_bytes') or k.startswith('b:') else z
                prev[x['id']] = (t, c); return x, t, ts, {k: round(v, 3) for k, v in o.items()}, ''
            except Exception as e: bad[x['id']] = bad.get(x['id'], 0) + 1; return x, time.time(), ts, None, str(e) or type(e).__name__
        try:
            if 'state' in d['items'] and not d.get('_resume'): self._state(d, xs, 'start')
            end = d['t1'] = time.time() + (d.pop('_rem', None) or d['dur'])      # 기간은 시작 상태를 읽은 다음부터 잰다
            ns = time.time() + d['sv'] if d['sv'] else 9e12; nx = time.time()
            with gzip.open(self.p(d['id'], 'live.jsonl.gz'), 'at') as h, cf.ThreadPoolExecutor(4) as p:
                while time.time() < end and not stop.is_set():
                    d['stage'], d['now'] = 'Live metrics', ''
                    if live:
                        for x, t, ts, v, e in p.map(one, live, [nx] * len(live)):
                            d['calls'] += 1
                            if v is None:
                                if e: d['err'][self.label(x)] = e
                                continue
                            d['last'][x['id']] = [t, v]
                            h.write(json.dumps([round(t, 2), x['id'], v, round(ts, 2)], ensure_ascii=False) + '\n')      # 넷째 값 = 예정 시각
                            if self.on_value:
                                try: self.on_value(x['id'], t, v)
                                except Exception: pass
                            hot = max([z for k, z in v.items() if re.match(r'DPDK core \d+ %', k)] or [0])
                            if d['guard'] and x['kind'] == 'edge' and hot >= 90: d['note'] = 'Stopped by the safety limit: a DPDK core of %s reached %.0f%%' % (x['name'], hot); d['_skip'] = 1; stop.set()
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
            if d.get('_suspend'):      # 어플라이언스가 꺼지는 중: 끝내지 않고 남겨 두었다가 다시 켜지면 이어 간다
                self.s.q('update coll set doc=? where id=?', json.dumps(self.pub(d)), d['id']); self.run.pop(d['id'], None); return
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

    def suspend_all(self):
        """종료 직전: 돌던 수집을 중단 표시 없이 멈춘다(다시 켜지면 남은 기간을 이어서 수집)"""
        for d in list(self.run.values()):
            if d['t'] + d['dur'] > time.time() + 30: d['_suspend'] = 1; d['_skip'] = 1
            d['_stop'].set()
        for _ in range(50):
            if not self.run: break
            time.sleep(.2)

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

    def live(self, i, slot=False):
        """(시각, 개체, 값). slot=True 면 넷째로 예정 시각(예전 파일은 읽은 시각)을 붙인다"""
        M = (self.doc(i) or {}).get('m') or {}
        for r in self._live(i):
            t, x, v = r[:3]; sel = M.get(x); v = {k: z for k, z in v.items() if mwant(k, sel)} if sel else v
            yield (t, x, v, r[3] if len(r) > 3 else t) if slot else (t, x, v)

    def _live(self, i):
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
        for t, x, o, ts in self.live(i, slot=True):
            d = per.setdefault(x, {'cols': [], 'rows': {}, 'slot': {}}); row = d['rows'].setdefault(int(round(t)), {}); d['slot'][int(round(t))] = ts
            for k, v in o.items():
                if k not in d['cols']: d['cols'].append(k)
                row[k] = v
        data = [(nm.get(x, x), ['Time (%s)' % tz] + d['cols'], [[iso(t)] + [d['rows'][t].get(c, '') for c in d['cols']] for t in sorted(d['rows'])]) for x, d in per.items()]
        # 한 장에 모든 값: 수집 간격 단위로 시각을 맞춰 한 줄에(첫 열 시간 위에서 아래로, 열마다 개체 · 메트릭)
        iv = max(1, int(r.get('iv') or 10)); allc, allr = [], {}
        for x, d in per.items():
            for c in d['cols']: allc.append((x, c))
            for t, row in d['rows'].items():
                k = int(round(d['slot'].get(t, t) / iv) * iv); o = allr.setdefault(k, {})      # 예정 시각 기준: 회차마다 칸 하나
                for c, v in row.items(): o[(x, c)] = v
        allh = ['Time (%s)' % tz] + ['%s · %s' % (nm.get(x, x), c) for x, c in allc]; allR = [[iso(t)] + [allr[t].get(k, '') for k in allc] for t in sorted(allr)]
        sh = ('Summary', ['Object', 'Metric', 'Samples', 'Lowest', 'Average', 'Highest', 'Highest at', 'Last'], [s_[:6] + [iso(s_[6]), s_[7]] for s_ in r['sum']])
        ch = ('Changes', ['Between', 'And', 'Severity', 'Device', 'Object', 'Type', 'Item', 'What changed', 'Before', 'After', 'Note'], [[iso(c['t0']), iso(c['t1']), c['sev'], c['dev'], c['obj'], c['cat'], c['item'], c['what'], c['a'], c['b'], c.get('why', '')] for c in r['changes']])
        # 먼저 볼 것(nsx-analyzer와 같은 기준): 그 시간 동안 생긴 드롭 · 오류, half-open, 높은 사용률, 상태 변화
        F = findings(per, nm, iso); sev = {'bad': 'Critical', 'warn': 'Warning', 'info': 'Info'}
        for c in r['changes']: F.append([sev.get(c['sev'], 'Info'), c['dev'], c['item'] or c['cat'], '%s: %s -> %s (between %s and %s)' % (c['what'], c['a'], c['b'], iso(c['t0'])[11:], iso(c['t1'])[11:]), iso(c['t1'])])
        F.sort(key=lambda z: (['Critical', 'Warning', 'Info'].index(z[0]) if z[0] in ('Critical', 'Warning', 'Info') else 3, z[4]))
        fh = ['Severity', 'Object', 'Item', 'What happened', 'Time']
        if not F: F = [['OK', '', '', 'No drops, errors, rising half-open connections, high utilization or state changes during the window', '']]
        info = [['Name', r.get('name', '')], ['Started', iso(r['t'])], ['Ended', iso(r.get('end') or 0)], ['First value', iso(min(allr)) if allr else ''], ['Last value', iso(max(allr)) if allr else ''], ['Values cover', ('%d min %d s' % divmod(max(allr) - min(allr), 60)) if allr else ''], ['Time zone', tz], ['Interval', '%s s' % r.get('iv', '')], ['Objects', ', '.join(o['name'] for o in r['objs'])], ['Collected', ', '.join(r.get('items', []))], ['Samples', r.get('n', '')], ['By', r.get('who', '')], ['', ''],
                ['Sheet', 'What it shows'], ['Findings', 'Look here first: drops and errors, half-open connections, high utilization and state changes during the window'], ['All values', 'Every metric of every object, one row per interval. Counters are shown as per-second rates'], ['Summary', 'Lowest, average and highest value of each metric, and when the highest was seen'], ['Changes', 'State that changed between snapshots (BGP, routes, HA, tunnels, LB members)'], ['<object>', 'The values of one object']]
        if fm == 'xlsx': return xlsx.book([('Run info', ['Item', 'Value'], info), ('Findings', fh, F), ('All values', allh, allR), sh, ch if r['changes'] else ('Changes', ch[1], [['', '', '', '', '', '', '', 'No state change was found' if 'state' in r.get('items', []) else 'State was not compared (option not selected)', '', '', '']])] + data)
        def sheet(h, R): s_ = io.StringIO(); w = csv.writer(s_); w.writerow(h); w.writerows(R); return '\ufeff' + s_.getvalue()
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('00-run-info.csv', sheet(['Item', 'Value'], info)); z.writestr('10-findings.csv', sheet(fh, F)); z.writestr('20-all-values.csv', sheet(allh, allR)); z.writestr('30-summary.csv', sheet(sh[1], sh[2]))
            z.writestr('40-changes.csv', sheet(ch[1], ch[2]))
            for n, h, R in data: z.writestr('50-values-%s.csv' % re.sub(r'[^\w.-]+', '_', n), sheet(h, R))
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
