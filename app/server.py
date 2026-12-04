import asyncio, math, socket, calendar, urllib.parse, datetime, io, ipaddress, json, os, re, secrets, shutil, ssl, subprocess, sys, time, zipfile
from aiohttp import web, WSMsgType
sys.path.insert(0, os.path.dirname(__file__))
from store import Store, ROLES
import xlsx, alerts, cmdlib
from devices import Fabric, STAT
from hub import Hub
from vsphere import VC, peer
from capture import Captures
from jobs import Jobs
import diag, inspect_, pkt, tempfile, ff, copy, watch, cmpstate, collect
from record import Records

T0 = time.time()
ROOT = os.environ.get('NT_DATA', os.path.join(os.path.dirname(__file__), '..', 'data'))
STATIC = os.path.join(os.path.dirname(__file__), '..', 'static')
try: BUILD = time.strftime('%Y%m%d-%H%M', time.localtime(max(os.path.getmtime(os.path.join(STATIC, x)) for x in ('app.js', 'app.css', 'ko.js'))))
except OSError: BUILD = ''
try: VER = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'VERSION')).read().strip()
except OSError: VER = '?'
S = Store(os.path.abspath(ROOT)); FAB = None
JOBS = Jobs(S, lambda: FAB)
C = Captures(S, lambda: FAB, JOBS)
REC = Records(S)
KEYS = ('manager', 'nsx_user', 'nsx_pw', 'verify', 'same_edge', 'name', 'desc', 'fp', 'edge_user', 'edge_pw', 'edge_root_pw', 'host_pw', 'overrides')
SECRET = ('nsx_pw', 'edge_pw', 'edge_root_pw', 'host_pw', 'overrides')


def load():
    global FAB
    old, c = FAB, S.get('target'); FAB = Hub(S, c) if c else None
    if FAB: FAB.jobs = JOBS; FAB.restore()
    if old: old.close()


def off(f, *a): return asyncio.get_running_loop().run_in_executor(None, f, *a)
def J(x, status=200):
    r = web.json_response(x, status=status, dumps=lambda o: json.dumps(o, ensure_ascii=False)); r.enable_compression(); return r      # 수천 개 목록도 수백 KB로 보낸다


def need(role):
    def deco(f):
        async def w(r):
            u = S.who(r.cookies.get('nt', ''))
            if not u: return J({'error': 'Login required'}, 401)
            if ROLES[u['role']] < ROLES[role]: return J({'error': 'Permission denied'}, 403)
            if u.get('must') and f.__name__ not in ('me',): return J({'error': 'Change your password first'}, 403)
            r['u'] = u; return await f(r)
        return w
    return deco


@web.middleware
async def guard(request, handler):
    r, h = request, handler
    o = r.headers.get('Origin')
    if (r.method not in ('GET', 'HEAD') or r.headers.get('Upgrade')) and (not o or o.split('://')[-1] != r.host):
        return J({'error': 'Request not allowed'}, 403)
    try: resp = await h(r)
    except web.HTTPException: raise
    except PermissionError as e: resp = J({'error': str(e)}, 401)
    except (ValueError, KeyError, TypeError) as e: resp = J({'error': str(e) or 'Invalid request'}, 400)
    except Exception as e: resp = J({'error': str(e) or type(e).__name__}, 502)
    if not resp.prepared:
        resp.headers.update({'X-Build': BUILD, 'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'"})
    return resp


async def login(r):
    b = await r.json()
    # 업데이트 전에 열어 둔 화면은 로그인해도 옛 코드가 계속 돈다. 브라우저에서 온 요청만 확인한다
    if r.headers.get('Sec-Fetch-Mode') and r.headers.get('X-Client-Build') != BUILD: raise PermissionError('VitalOne was updated. Reload this page (Ctrl+F5 or Cmd+Shift+R), then log in')
    if len({s['name'] for s in S.sessions.values() if s['exp'] > time.time()} - {b['name']}) >= ff.L['users']: raise PermissionError('This size (%s) allows %d concurrent users' % (ff.L['name'], ff.L['users']))
    t = await off(S.login, b['name'], b['pw'], r.remote); S.audit(b['name'], 'login', ip=r.remote)
    x = J({'ok': 1}); x.set_cookie('nt', t, httponly=True, secure=True, samesite='Strict', max_age=sett()['session_h'] * 3600); return x


async def logout(r):
    S.sessions.pop(r.cookies.get('nt', ''), None); return J({'ok': 1})


@need('viewer')
async def me(r): return J({'name': r['u']['name'], 'role': r['u']['role'], 'ready': bool(FAB), 'must': bool(r['u'].get('must')), 'version': VER, 'build': BUILD})


def fab():
    if not FAB: raise ValueError('Register NSX in Integrations first')
    return FAB


@need('viewer')
async def tree(r):
    fab()
    if r.query.get('refresh'): await sync_run(r['u']['name'], 'all')
    f = fab()
    if not f.tree_: return J({'none': 1})
    return J(dict(f.tree_, vc={k: {a: b for a, b in v.items() if a not in ('vms',)} | {'nvm': len(v.get('vms', []))} for k, v in (f.tree_.get('vc') or {}).items()}))


SY = {'run': False, 'step': '', 'err': '', 't0': 0, 'id': 0}


async def sync_run(who, scope):
    if SY['run']: raise ValueError('A sync is already running')
    w = 60 - (time.time() - SY.get('end', 0))
    if w > 0 and fab().tree_: raise ValueError('The inventory was just synced. Try again in %d seconds' % (w + 1))
    fab().sstop.clear()
    if scope not in ('all', 'nsx') and scope not in fab().vcs and not (scope.startswith('nsx:') and fab().by_px(scope[4:])): raise ValueError('Object not found')
    SY.update(run=True, step='Starting', err='', t0=time.time(), id=SY['id'] + 1)
    try:
        async with app_lock():
            d = await off(fab().sync, scope, lambda s: SY.update(step=s)); d['who'] = who; h = (S.get('syncs') or [])[:99]; S.put('syncs', [d] + h); S.audit(who, 'inventory.sync', scope=scope, sec=d['sec'], api=d['api'], ssh=d['ssh'], vc=d['vc']); return d
    except Exception as e:
        SY['err'] = str(e) or type(e).__name__; S.put('syncs', [{'t': time.time(), 'scope': scope, 'sec': round(time.time() - SY['t0'], 1), 'who': who, 'fail': SY['err']}] + (S.get('syncs') or [])[:99]); raise
    finally: SY['run'] = False; SY['end'] = 0 if FAB and FAB.sstop.is_set() else time.time()


TL = asyncio.Lock()


def app_lock(): return TL


@need('operator')
async def sync_post(r):
    b = await r.json(); fab()
    if b.get('disconnect'): [await w.close() for L in list(LIVE.values()) for w in list(L)]; await off(fab().reap, -1, True); S.audit(r['u']['name'], 'disconnect'); return J({'ok': 1})
    if b.get('cancel'):
        if SY['run']: fab().sstop.set(); S.audit(r['u']['name'], 'sync.cancel')
        return J({'ok': 1})
    if SY['run']: raise ValueError('A sync is already running')
    w = 60 - (time.time() - SY.get('end', 0))
    if w > 0 and fab().tree_: raise ValueError('The inventory was just synced. Try again in %d seconds' % (w + 1))
    sc_ = b.get('scope') or 'all'
    if sc_ not in ('all', 'nsx', *fab().vcs) and not (sc_.startswith('nsx:') and fab().by_px(sc_[4:])): raise ValueError('Object not found, or the vCenter is stopped')
    async def go():
        try: await sync_run(r['u']['name'], b.get('scope') or 'all')
        except Exception: pass
    SY['task'] = asyncio.create_task(go()); await asyncio.sleep(.05); return J({'ok': 1})


def ffsum():
    """화면에 보이는 사용량과 초과 항목: 등록한 모든 NSX의 합계"""
    if not FAB: return None, ''
    fs = [f for f in FAB.fabs if (f.tree_ or {}).get('cnt')]
    if not fs: return None, ''
    t = fs[0].total(fs[0].tree_['cnt']); t['nsx'] = len(FAB.fabs); return t, ff.say(ff.check(t)[0])


@need('viewer')
async def sync_get(r): return J(dict({k: SY[k] for k in ('run', 'step', 'err', 't0', 'id')}, now=time.time(), hist=S.get('syncs') or [], ff=ff.L, all=ff.ALL, cnt=ffsum()[0], over=ffsum()[1], t=(FAB.tree_ or {}).get('t') if FAB else None))


@need('viewer')
async def rec_list(r): return J({'rows': REC.list(), 'used': REC.used(), 'quota': REC.quota(), 'full': REC.full})


@need('viewer')
async def rec_get(r):
    """기록 다시 보기. 값이 많으면 고르게 줄여 보낸다."""
    i = r.match_info['id']; a, b, mx = float(r.query.get('a', 0)), float(r.query.get('b', 9e12)), min(5000, int(r.query.get('max', 1500))); m = S.q('select * from rec where id=?', i)
    if not m: raise ValueError('Recording not found')
    def go():
        L = [x for x in REC.rows(i) if a <= x[0] <= b]; k = max(1, -(-len(L) // mx))
        if m[0]['kind'] == 'top': L = [[t, {'cpu': d['cpu'], 'mem': d['mem'], 'worst': max([v['rdymax'] for v in d['vm']] or [0])}] for t, d in L]
        if k > 1 and m[0]['kind'] in ('live', 'top', 'core'):
            # 줄일 때 순간 최고값이 사라지지 않게 구간마다 값이 가장 큰 표본을 남긴다
            s = lambda x: max([v for v in (x[1].values() if m[0]['kind'] == 'live' else [x[1]['cpu']['avg']] if m[0]['kind'] == 'top' else [z['usage'] for z in x[1]['svc']] or [0]) if isinstance(v, (int, float))] or [0]); L = [max(L[q:q + k], key=s) for q in range(0, len(L), k)]
        return {'meta': m[0], 'rows': L, 'step': k}
    return J(await off(go))


@need('viewer')
async def rec_at(r):
    i, t = r.match_info['id'], float(r.query['t']); x = await off(lambda: min(REC.rows(i), key=lambda z: abs(z[0] - t), default=None))
    if not x: raise ValueError('Recording not found')
    return J({'t': x[0], 'd': x[1]})


@need('viewer')
async def rec_csv(r):
    """기록 하나를 CSV 또는 Excel(데이터 + 요약)로"""
    i = r.match_info['id']; m = S.q('select * from rec where id=?', i); fm = r.query.get('f', 'csv')
    if not m: raise ValueError('Recording not found')
    if fm not in ('csv', 'xlsx'): raise ValueError('Download as CSV or Excel')
    m = m[0]
    def go():
        h, R = rec_table(m); return csv_text(h, R) if fm == 'csv' else xlsx.book([('Data', h, R), ('Summary', SUMH, summary_rows(h, R))])
    S.audit(r['u']['name'], 'record.download', id=i, f=fm); return dl(await off(go), fname(m['note'] or m['kind'], m['name'], time.strftime('%Y-%m-%d_%H%M', time.localtime(m['t0']))), fm)


@need('viewer')
async def met_objs(r):
    """저장된 값이 있는 대상"""
    REC.sweep(); return J(S.q("select obj,kind,max(name) name,min(t0) t0,max(t1) t1,sum(n) n,count(*) c from rec where kind in ('live','top','core') group by obj,kind order by t1 desc"))


def span(r):
    a, b = float(r.query['a']), float(r.query['b'])
    if not b > a or b - a > 400 * 86400: raise ValueError('Invalid time range')
    return a, b


@need('viewer')
async def met_get(r): a, b = span(r); return J(await off(REC.series, r.query['obj'], r.query['kind'], a, b, min(5000, int(r.query.get('max', 1500)))))


def tzname():
    z = time.strftime('%z'); return 'UTC%s:%s' % (z[:3], z[3:])


def fstamp(t): return time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t)) if t else ''


def csv_text(head, rows):
    """분석용 CSV: UTF-8 BOM(Excel에서 한글이 깨지지 않게), 숫자는 숫자로"""
    e = lambda v: '"' + str('' if v is None else v).replace('"', '""') + '"'
    return '\ufeff' + '\r\n'.join(','.join(str(v) if isinstance(v, (int, float)) and not isinstance(v, bool) else e(v) for v in r) for r in [head] + rows) + '\r\n'


def summary_rows(head, rows):
    """열마다 표본 · 최저 · 평균 · 최고 · 최고 시각"""
    o = []
    for j, h in enumerate(head[1:], 1):
        v = [(r[j], r[0]) for r in rows if j < len(r) and isinstance(r[j], (int, float)) and not isinstance(r[j], bool)]
        if v: mx = max(v); o.append([h, len(v), min(x for x, _ in v), round(sum(x for x, _ in v) / len(v), 3), mx[0], mx[1]])
    return o


SUMH = ['Metric', 'Samples', 'Lowest', 'Average', 'Highest', 'Highest at']


def rec_table(m):
    """기록 하나 → 머리글 · 행(첫 열 시간, 항목마다 열)"""
    from record import flat
    R = [(t, flat(m['kind'], d)) for t, d in REC.rows(m['id'])]; c = []; [c.append(q) for _, d in R for q in d if q not in c]
    return ['Time (%s)' % tzname()] + c, [[fstamp(t)] + [d.get(q, '') for q in c] for t, d in R]


def fname(*a): return re.sub(r'[\\/:*?"<>|\s]+', '_', '_'.join(str(x) for x in a if x))[:120].strip('_')


def dl(body, name, fm):
    ct = {'csv': 'text/csv; charset=utf-8', 'xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'zip': 'application/zip'}[fm]
    return web.Response(body=body if isinstance(body, bytes) else body.encode(), headers={'Content-Disposition': 'attachment; filename="%s.%s"; filename*=UTF-8\'\'%s.%s' % (re.sub(r'[^A-Za-z0-9._-]+', '_', name).strip('_') or 'VitalOne', fm, urllib.parse.quote(name), fm), 'Content-Type': ct})


@need('viewer')
async def met_export(r):
    """여러 대상 · 여러 항목을 분석용 표 하나로: 첫 열 시간, 항목마다 열(대상이 여럿이면 열 이름 앞에 대상). CSV 또는 Excel(데이터 + 요약 시트)"""
    a, b = span(r); S_ = json.loads(r.query['s'])[:30]; fm = r.query.get('f', 'csv')
    if fm not in ('csv', 'xlsx'): raise ValueError('Download as CSV or Excel')
    raw = r.query.get('raw') == '1'
    def go():
        cols, ser, st = [], {}, 0
        one = len({x.get('name', '') for x in S_}) <= 1
        for x in S_:
            for t, d in REC.series(x['obj'], x['kind'], a, b, 10 ** 9)['rows']:
                for k, v in d.items():
                    if x.get('m') and k not in x['m']: continue
                    c = k if one else '%s · %s' % (x.get('name', ''), k)
                    if c not in cols: cols.append(c)
                    ser.setdefault(c, []).append((t, v))
        for c in ser: ser[c].sort(key=lambda z: z[0])
        head = ['Time (%s)' % tzname()] + cols
        def med(L):
            d = sorted(L[i + 1][0] - L[i][0] for i in range(len(L) - 1) if L[i + 1][0] > L[i][0])
            return d[len(d) // 2] if d else 0
        iv = {c: med(ser[c]) for c in cols}
        if raw or not cols:      # 원본 표본: 기록된 시각 그대로
            rows = {}
            for c in cols:
                for t, v in ser[c]: rows.setdefault(int(round(t)), {})[c] = v
            R = [[fstamp(t)] + [rows[t].get(c, '') for c in cols] for t in sorted(rows)]; how = 'Raw samples at the time each value was read'
        else:      # 공통 시간 격자: 가장 촘촘한 항목의 간격, 칸마다 그 시각 직전 값(자기 간격의 1.5배 안)
            g = [v for v in iv.values() if v > 0]; m = min(g) if g else 5
            st = next((n for n in (1, 2, 5, 10, 15, 20, 30, 60, 120, 300, 600, 900, 1800, 3600) if n >= m * 0.9), 3600)
            t0 = min(L[0][0] for L in ser.values() if L); t1 = max(L[-1][0] for L in ser.values() if L)
            g0 = -(-int(t0) // st) * st; grid = list(range(g0, int(t1) + st, st)); R = []; pos = {c: 0 for c in cols}; lastv = {c: None for c in cols}
            for gt in grid:
                row = [fstamp(gt)]
                for c in cols:
                    L = ser[c]; i = pos[c]
                    while i < len(L) and L[i][0] <= gt + 0.5: lastv[c] = L[i]; i += 1
                    pos[c] = i; z = lastv[c]; hold = max(st, (iv[c] or st) * 1.5)
                    row.append(z[1] if z and gt - z[0] < hold else '')
                R.append(row)
            while R and all(v == '' for v in R[-1][1:]): R.pop()
            while R and all(v == '' for v in R[0][1:]): R.pop(0)
            how = 'Every %d s. Each cell holds the latest value read at or before that time, kept for up to 1.5 x that column\'s own interval. Blank means no value in that window (reading stopped or the device did not answer)' % st
        if fm == 'csv': return csv_text(head, R)
        smp = [[c, round(iv[c], 1) if iv[c] else '', len(ser[c]), ('Read less often than the rows, so the same value repeats until the next read' if not raw and st and iv[c] > st * 1.2 else '')] for c in cols]
        # 요약은 격자에 채운 행이 아니라 실제로 읽은 값으로 계산한다(채운 칸은 같은 값이 반복돼 표본 수와 평균이 틀어진다)
        sr = [[h, len(L), min(v for _, v in L), round(sum(v for _, v in L) / len(L), 3), max(L, key=lambda z: z[1])[1], fstamp(max(L, key=lambda z: z[1])[0])] for h, L in ((c, [z for z in ser[c] if isinstance(z[1], (int, float)) and not isinstance(z[1], bool)]) for c in cols) if L]
        return xlsx.book([('Data', head, R), ('Summary', SUMH, sr), ('Sampling', ['Column', 'Read every (s)', 'Values read', 'Note'], smp + [['', '', '', ''], ['Rows', how, '', '']])])
    nm = fname('VitalOne', '-'.join(sorted({x.get('name', '') for x in S_}))[:60], time.strftime('%Y-%m-%d_%H%M', time.localtime(a)))
    S.audit(r['u']['name'], 'metrics.export', n=len(S_), f=fm); return dl(await off(go), nm, fm)


@need('viewer')
async def rec_zip(r):
    """고른 기록 여러 개: Excel이면 한 파일(목록 시트 + 기록마다 시트), CSV면 zip(기록마다 CSV + index.csv)"""
    ids = r.query.get('ids', '').split(',')[:300]; fm = r.query.get('f', 'xlsx')
    if fm not in ('csv', 'xlsx'): raise ValueError('Download as CSV or Excel')
    def go():
        REC.sweep(True); idx, sheets, used = [], [], set()
        for i in ids:
            m = S.q('select * from rec where id=?', i)
            if not m or not os.path.exists(REC.path(i)): continue
            m = m[0]; h, R = rec_table(m); base = fname(m['note'] or m['kind'], m['name'], time.strftime('%Y-%m-%d_%H%M', time.localtime(m['t0']))) if fm == 'csv' else fname(m['name'][:14], time.strftime('%m-%d %H%M%S', time.localtime(m['t0']))); fn, k = base, 2
            while fn in used: fn = '%s_%d' % (base, k); k += 1
            used.add(fn); sheets.append((fn, h, R))
            idx.append([fn + ('.csv' if fm == 'csv' else ''), m['note'], m['name'], m['kind'], fstamp(m['t0']), fstamp(m['t1']), m['n'], fstamp(m['exp']) if m['exp'] else '', m['who']])
        ih = ['File' if fm == 'csv' else 'Sheet', 'Recording', 'Object', 'Type', 'Start (%s)' % tzname(), 'End', 'Samples', 'Kept until', 'By']
        if fm == 'xlsx': return xlsx.book([('Index', ih, [[x[0][:31]] + x[1:] for x in idx])] + sheets)
        o = io.BytesIO()
        with zipfile.ZipFile(o, 'w', zipfile.ZIP_DEFLATED) as z:
            for fn, h, R in sheets: z.writestr(fn + '.csv', csv_text(h, R))
            z.writestr('index.csv', csv_text(ih, idx))
        return o.getvalue()
    S.audit(r['u']['name'], 'record.download', n=len(ids), f=fm); return dl(await off(go), 'VitalOne-recordings-' + time.strftime('%Y-%m-%d_%H%M'), fm if fm == 'xlsx' else 'zip')


@need('viewer')
async def alerts_get(r):
    """조건 · 지금 발생 중 · 최근 기록 · 발송 경로 설정 여부"""
    act = ALR.active(); c = S.get('notify') or {}
    rules = [dict(x, active=x['id'] in act, now=ALR.now(x['id'])) for x in ALR.rules()]
    return J({'rules': rules, 'events': ALR.events(int(r.query.get('n', 300))), 'delivery': {'smtp': bool((c.get('smtp') or {}).get('host')), 'syslog': bool((c.get('syslog') or {}).get('host')), 'webhook': bool((c.get('webhook') or {}).get('url'))}})


@need('operator')
async def alerts_post(r):
    b = await r.json(); u = r['u']['name']
    if b.get('add'):
        n = []
        for z in b['add'][:50]: n.append(ALR.add(u, z['obj'], z.get('name') or z['obj'], z['metric'], z.get('op', '>'), z['val'], z.get('hold', 0)))
        S.audit(u, 'alert.add', n=len(n)); return J({'ids': n})
    if b.get('delete'): ALR.delete(str(b['delete'])); S.audit(u, 'alert.delete', id=b['delete']); return J({'ok': 1})
    if 'enable' in b: ALR.enable(str(b['id']), bool(b['enable'])); return J({'ok': 1})
    raise ValueError('Invalid request')


@need('admin')
async def notify_get(r):
    c = json.loads(json.dumps(S.get('notify') or {}))
    if (c.get('smtp') or {}).get('pwe'): c['smtp'].pop('pwe'); c['smtp']['has_pw'] = True
    w = c.get('webhook') or {}
    for k in ('token', 'secret'):
        if w.pop(k + 'e', None): w['has_' + k] = True
    return J(c)


@need('admin')
async def notify_post(r):
    b = await r.json(); c = S.get('notify') or {}
    if b.get('test'): return J({'result': await off(ALR.send, 'Test message from VitalOne. If you can read this, alert delivery works.', None, 'test', None, b['test'] if b['test'] in ('smtp', 'syslog', 'webhook') else None) or 'No delivery is set up'})
    for k in ('smtp', 'syslog', 'webhook'):
        if k in b:
            v = {x: str(y)[:500] for x, y in (b[k] or {}).items() if x in ('host', 'port', 'security', 'user', 'password', 'from', 'to', 'proto', 'url', 'insecure', 'format', 'header', 'token', 'secret', 'link')}
            if k == 'smtp': pw = v.pop('password', ''); v['pwe'] = S.f.encrypt(pw.encode()).decode() if pw else (c.get('smtp') or {}).get('pwe', '')
            if k == 'webhook':
                if v.get('url') and not re.match(r'^https?://', v['url']): raise ValueError('The webhook URL must start with http:// or https://')
                for z in ('token', 'secret'):      # 비워 두면 저장된 값을 유지, \"-\" 이면 지운다
                    t = v.pop(z, ''); v[z + 'e'] = '' if t == '-' else S.f.encrypt(t.encode()).decode() if t else (c.get('webhook') or {}).get(z + 'e', '')
            c[k] = v
    S.put('notify', c); S.audit(r['u']['name'], 'alert.delivery', smtp=bool((c.get('smtp') or {}).get('host')), syslog=bool((c.get('syslog') or {}).get('host')), webhook=bool((c.get('webhook') or {}).get('url'))); return J({'ok': 1})


@need('viewer')
async def xlsx_post(r):
    """화면의 표를 Excel로(머리글 · 행을 받아 그대로)"""
    b = await r.json(); head = [str(h)[:200] for h in (b.get('head') or [])][:200]; rows = (b.get('rows') or [])[:200000]
    nm = fname(str(b.get('name') or 'VitalOne')); return dl(await off(xlsx.book, [(nm[:31] or 'Data', head, rows)]), nm, 'xlsx')


@need('viewer')
async def rec_space(r):
    """기록 공간 사용량과 한도(크기별). 90%를 넘으면 오래된 기록부터 지운다"""
    return J({'used': await off(REC.used), 'quota': REC.quota()})


@need('viewer')
async def rec_on(r):
    """지금 녹화 중인 대상(화면을 다시 열어도 녹화 표시를 이어 가려고)"""
    REC.sweep(); return J([{'kind': k, 'obj': o, 't0': v.get('t0', 0), 'note': v.get('note', '')} for (k, o), v in list(REC.on.items())])


@need('operator')
async def rec_post(r):
    b = await r.json(); u = r['u']['name']; keep = min(90 * 86400, max(3600, int(b.get('keep') or 86400))); note = str(b.get('note') or '')[:200]
    if b.get('start'):
        L = [(str(z['kind']), str(z['obj'])) for z in b['start'][:60]]; REC.start(L, u, keep, note); S.audit(u, 'record.start', n=len(L), keep_h=keep // 3600); return J({'ok': 1})
    if b.get('stop'): await off(REC.stop, [(str(z['kind']), str(z['obj'])) for z in b['stop'][:60]]); S.audit(u, 'record.stop', n=len(b['stop'])); return J({'ok': 1})
    if b.get('save'):
        k = b['save']; z = LASTR.get((u, k))
        if not z: raise ValueError('There is no result to save. Run it again')
        await off(REC.one, k, k, z[0], u, z[1], keep, note); S.audit(u, 'record.save', kind=k, keep_h=keep // 3600); return J({'ok': 1})
    if b.get('extend'):
        for i in b['extend'][:500]: S.q('update rec set exp=? where id=?', time.time() + keep, str(i))
        S.audit(u, 'record.keep', n=len(b['extend']), keep_h=keep // 3600); return J({'ok': 1})
    if b.get('wipe'):
        a, z = float(b['a']), float(b['b'])
        if not z > a: raise ValueError('Invalid time range')
        g, c = await off(REC.wipe, a, z, b.get('obj') or None, b.get('kind') or None); S.audit(r['u']['name'], 'record.wipe', a=a, b=z, obj=b.get('obj', ''), gone=g, cut=c); return J({'gone': g, 'cut': c})
    if b.get('delete'): await off(REC.delete, [str(i) for i in b['delete']][:500]); S.audit(r['u']['name'], 'record.delete', n=len(b['delete']))
    elif b.get('id'): S.q('update rec set note=? where id=?', str(b.get('note', ''))[:200], str(b['id']))
    else: raise ValueError('Invalid request')
    return J({'ok': 1})


def target(r):
    x = fab().idx.get(r.match_info['id'])
    if not x: raise ValueError('Object not found. Sync the inventory')
    return x


@need('viewer')
async def sessions(r):
    x = target(r); rows = await off(fab().sessions, x); q = r.query.get('q', '').lower().split()
    hit = [s for s in rows if all(w in ' '.join(str(v) for v in s.values()).lower() for w in q)]
    def top(k):
        n = {}
        for s in hit: ip = s[k].rsplit(':', 1)[0]; n[ip] = n.get(ip, 0) + 1
        return sorted(n.items(), key=lambda z: -z[1])[:10]
    await off(diag.name_rules, fab().of(x), hit[:1000])
    return J({'total': len(rows), 'match': len(hit), 'rows': hit[:1000], 'top_src': top('src'), 'top_dst': top('dst')})


@need('viewer')
async def views(r):
    x = target(r); nsx_only = {'bfd', 'seg', 'filter', 'vsip', 'dfwlog'} if x.get('nonsx') else set()      # NSX가 준비되지 않은 호스트에는 NSX 전용 탭이 없다
    return J([[k, t] for k, t, _ in inspect_.VIEWS.get(x['kind'], []) if k not in nsx_only])


@need('viewer')
async def view(r): x = target(r); return J(await off(inspect_.view, fab().of(x), x, r.match_info['v']))


async def ready():
    f = fab()
    if not f.tree_: raise ValueError('Read the inventory first')
    return f


@need('viewer')
async def health_prog(r):
    p = getattr(FAB, 'hprog', None) or {}
    return J({'n': p.get('n', 0), 'total': p.get('total', 0), 'now': list(p.get('now', []))[:6], 'run': r.app['hlock'].locked()})


@need('viewer')
async def health_cancel(r):
    f = fab(); e = getattr(f, 'hstop', None)
    if e: e.set()
    S.audit(r['u']['name'], 'health-cancel'); return J({'ok': True})


@need('viewer')
async def health(r):
    async with r.app['hlock']:
        # 대상을 고르지 않은 점검은 없다. 전체를 읽는 경로를 두지 않는다
        f = await ready(); c = set(z for z in (r.query.get('c') or '').split(',') if z); ids = set(z for z in (r.query.get('ids') or '').split(',') if z) & set(f.idx); ids = {i for i in ids if f.idx[i]['kind'] in ('edge', 'host', 'mgr')}
        if not c: raise ValueError('Select what to check')
        if not any(f.idx[i]['kind'] != 'mgr' for i in ids) and not c & {'n.mgr', 'n.alarm', 'n.vc'}: raise ValueError('Select the devices to check')
        if sum(f.idx[i]['kind'] == 'edge' for i in ids) > 20 or sum(f.idx[i]['kind'] == 'host' for i in ids) > 40: raise ValueError('Select up to 20 Edges and 40 hosts per run')
        d = await off(f.health, diag, ids, c); n = lambda s: sum(z['sev'] == s for z in d['find']); LASTR[(r['u']['name'], 'health')] = ('Health check: critical %d, warning %d' % (n('bad'), n('warn')), d); keep('health', d); return J(d)


@need('viewer')
async def find(r): f = await ready(); q = dict(r.query); return J(await off(diag.find_sessions, f.of(q['ids'].split(',')[0]) if q.get('ids') else f.for_ip(q.get('ip', '')), q))


@need('viewer')
async def diagnose(r):
    f = await ready(); d = await off(diag.diagnose, f.for_ip(r.query.get('src', ''), r.query.get('dst', '')), dict(r.query)); q = r.query; LASTR[(r['u']['name'], 'diag')] = ('%s → %s %s %s' % (q.get('src'), q.get('dst'), q.get('proto', 'tcp'), q.get('port', '')), d); return J(dict(d, at=fab().tree_.get('t')))


@need('operator')
async def tep(r):
    b = await r.json(); S.audit(r['u']['name'], 'test.tep', size=b.get('size')); f = await ready(); src, dst = b.get('src') or [], b.get('dst') or []
    if not (src and dst): raise ValueError('Select source hosts and destinations')
    if len(src) > 10 or len(dst) > 30: raise ValueError('Select up to 10 source hosts and 30 destinations')
    return J(await off(diag.tep_mtu, f.of(src[0]), b.get('size', 1572), src, dst))


@need('operator')
async def trace(r):
    b = await r.json(); S.audit(r['u']['name'], 'test.traceflow', **{k: b.get(k) for k in ('src', 'dst', 'proto', 'port')}); f = await ready(); return J(await off(diag.traceflow, f.for_ip(b.get('src', ''), b.get('dst', '')), b))


@need('viewer')
async def cap_tcp(r): n = point(r); return J(await off(diag.tcp, C.path(r.match_info['cid'], n)))


@need('admin')
async def hostkeys(r):
    if r.method == 'POST': b = await r.json(); S.q('delete from hostkey where host=?', b['host']); S.audit(r['u']['name'], 'hostkey.reset', host=b['host']); load()
    return J(S.q('select * from hostkey'))


async def password(r):
    u = S.who(r.cookies.get('nt', ''))
    if not u: return J({'error': 'Login required'}, 401)
    b = await r.json(); S.sessions.pop(await off(S.login, u['name'], b['old'], r.remote), None)
    if b['old'] == b['new']: raise ValueError('The new password is the same as the current one')
    await off(S.set_user, u['name'], b['new'], u['role']); S.audit(u['name'], 'password'); return J({'ok': 1})


async def topper(i):
    last = 0
    while LIVE.get(i):
        try:
            f = fab(); h = f.idx.get(i[4:])
            if not h or h['kind'] != 'host': raise ValueError('Host not found')
            t, d = await off(f.top(h).next, last); last = t; msg = {'t': t, 'top': d}; await off(REC.put, 'top', h['id'], h['name'], WHO.get(i, ''), d, t)
        except Exception as e: msg = {'t': time.time(), 'error': str(e) or type(e).__name__}; await asyncio.sleep(3)
        for w in list(LIVE.get(i, ())):
            try: await asyncio.wait_for(w.send_json(msg), 3)
            except Exception: LIVE.get(i, set()).discard(w)
    LIVE.pop(i, None); f = FAB; t = f and f.tops.pop(i[4:], None)  # 녹화는 바로 끝내지 않는다: 90초 안에 돌아오면 이어 쓰고, 아니면 REC 가 끝낸다
    if t: t.stop = True


LIVE = {}      # 대상별 수집기 하나를 여러 화면이 함께 쓴다


IVS, WHO, WAKE, SINCE = {}, {}, {}, {}


def label(x):
    """기록 · 수집 · 알림에 쓰는 개체 이름: 같은 이름이 여럿이어도 구분되게 소속(Edge · 호스트 · VM)을 붙인다"""
    if x['kind'] == 'lif': return '%s / %s / %s' % (x.get('edge_name'), x.get('router'), x['name'])
    if x['kind'] == 'vnic': return '%s.%s' % (x['vm'], x['name'])
    if x.get('host_name'): return '%s / %s' % (x['host_name'], x['name'])
    if x['kind'] in ('lb', 'sr', 'pport') and x.get('edge'):
        f = FAB; e = next((z for z in (f.tree_ or {}).get('edges', []) if z.get('ip') == x['edge']), None) if f else None
        if e: return '%s / %s' % (e['name'], x['name'])
    return x['name']


def tick(t, iv):
    """기록 시각: 읽기 간격의 정각 격자(5초면 :00 :05 :10). 읽는 데 걸린 시간이 회차마다 달라도 간격이 일정하게 찍힌다."""
    return round(t / iv) * iv if iv >= 1 else t


class Same(Exception): pass


async def poller(i):
    prev, last, pvt = None, 0, None
    while LIVE.get(i):
        t0 = time.time(); ivn = min(IVS.get(i, {}).values() or [5])
        try:
            f = fab(); x = f.idx.get(i)
            if not x: raise ValueError('Object not found')
            g, c = await off(f.sample, x); tm = time.time(); vt = g.pop('_vt', None)
            if vt and vt == pvt: raise Same()      # vCenter 값이 아직 새로 만들어지지 않았다(20초 단위): 같은 값을 다시 기록하지 않는다
            pvt = vt; t = tick(tm, ivn)      # 기록 시각은 값을 읽어 온 때를 기준으로 격자에 맞춘다
            if t <= last: t = last + ivn if tm >= last + ivn * .5 else tm      # 같은 격자 칸에 두 번 찍히지 않게
            last = t; out = dict(g); dt = tm - prev[0] if prev else 0       # 초당 값은 실제로 읽은 시각 차이로 계산
            if dt > 0:
                for k, v in c.items():
                    if k not in prev[1]: continue
                    d = (v - prev[1][k]) / dt
                    if d < 0: continue                     # 카운터 초기화
                    if k == 'rx_bytes': out['Rx Mbps'] = d * 8e-6
                    elif k == 'tx_bytes': out['Tx Mbps'] = d * 8e-6
                    elif k == 'rx_packets': out['Rx pps'] = d
                    elif k == 'tx_packets': out['Tx pps'] = d
                    elif k == 'drop': out['Drop pps'] = d
                    elif k.startswith('b:'): out[k[2:]] = d * 8e-6
                    elif k.startswith('r:'): out[k[2:]] = d
                    elif k.startswith('d:') and (d > 0 or not k.startswith('d:rx_') and not k.startswith('d:tx_')): out['drop %s/s' % k[2:]] = d
            if out: await off(REC.put, 'live', i, label(x), WHO.get(i, ''), {k: round(v, 3) for k, v in out.items()}, t); ALR.feed(i, t, out)
            prev = (tm, c); msg = {'t': t, 'v': {k: round(v, 3) for k, v in out.items()}, 'cost': round(tm - t0, 2)}
        except Same: msg = None
        except Exception as e:
            msg = {'t': time.time(), 'error': str(e) or type(e).__name__, 'cost': round(time.time() - t0, 2)}
        for w in list(LIVE.get(i, ()) if msg else ()):
            try: await asyncio.wait_for(w.send_json(msg), 3)
            except Exception: LIVE.get(i, set()).discard(w)
        await asyncio.sleep(.2); e = WAKE.setdefault(i, asyncio.Event())
        while LIVE.get(i):      # 보는 사람이 없어지면 바로 끝내고, 간격이 바뀌면 다시 계산한다
            iv_ = min(IVS.get(i, {}).values() or [5])
            left = ((math.floor(t0 / iv_ + .5) + 1) * iv_ if iv_ >= 1 else t0 + iv_) - time.time()      # 다음 격자 시각까지
            if left <= 0: break
            e.clear()
            try: await asyncio.wait_for(e.wait(), left)
            except asyncio.TimeoutError: break
    LIVE.pop(i, None); WAKE.pop(i, None)  # 녹화는 90초 동안 유지(화면 이동 · 뒤로 가기 뒤 이어 쓰기), REC.sweep 이 끝낸다


@need('viewer')
async def live(r):
    top = bool(r.query.get('top')); x = target(r); iv = min(30, max(1, float(r.query.get('iv', 2)))); ws = web.WebSocketResponse(heartbeat=20); await ws.prepare(r)
    i = ('top:' if top else '') + x['id']; first = i not in LIVE
    if first and len(LIVE) >= ff.L['live']: await ws.send_json({'t': time.time(), 'error': 'This size (%s) allows %d live objects at once' % (ff.L['name'], ff.L['live']), 'cost': 0}); await ws.close(); return ws
    WHO[i] = r['u']['name']; LIVE.setdefault(i, set()).add(ws); IVS.setdefault(i, {})[ws] = iv
    if i in WAKE: WAKE[i].set()
    if first: SINCE[i] = time.time(); asyncio.create_task(topper(i) if top else poller(i))
    tok = r.cookies.get('nt', ''); t0 = time.time()
    try:
        while not ws.closed:
            if time.time() - t0 > LIVEMAX: await ws.send_json({'t': time.time(), 'error': 'Live data reached the %d-hour limit. Start it again to continue.' % (LIVEMAX // 3600), 'cost': 0}); await ws.close(); break
            try:
                m = await ws.receive(timeout=30)
                if m.type in (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.CLOSING, WSMsgType.ERROR): break
            except asyncio.TimeoutError: pass
            if not S.who(tok): await ws.close(); break
    finally:
        LIVE.get(i, set()).discard(ws); IVS.get(i, {}).pop(ws, None)
        if i in WAKE: WAKE[i].set()
    return ws


@need('operator')
async def cap_start(r):
    b = await r.json(); return J({'id': await off(C.start, r['u']['name'], b['points'], b.get('expr', ''), b.get('secs', 15), b.get('snap', 256))})


@need('viewer')
async def cap_list(r):
    st = S.get('settings') or {}
    def rows(): return [dict(json.loads(x['doc']), state=x['state'], size=C.size(x['id'])) for x in S.q('select id,doc,state from cap order by t desc limit 1000')]
    l = await off(rows); u = shutil.disk_usage(C.dir)
    if r.query.get('v') != '2': return J(l[:50])
    return J({'rows': l, 'keep': st.get('keep', SDEF['keep']), 'days': st.get('keep_days', SDEF['keep_days']), 'free': u.free, 'max': 8 << 30})


@need('operator')
async def cap_delete(r):
    b = await r.json(); ids = [x['id'] for x in S.q('select id from cap')] if b.get('all') else [str(i) for i in (b.get('ids') or [])][:1000]
    return J({'deleted': await off(C.delete, ids, r['u']['name'])})


def cap(r):
    d = C.get(r.match_info['cid'])
    if not d: raise ValueError('Capture not found')
    return d


@need('viewer')
async def cap_get(r): return J(cap(r))


@need('operator')
async def cap_stop(r):
    cap(r); d = C.run.get(r.match_info['cid'])
    if d: d['stop'] = True; S.audit(r['u']['name'], 'capture.stop', id=d['id'])
    return J({'ok': 1})


@need('viewer')
async def cap_compare(r): cap(r); return J(await off(C.compare, r.match_info['cid']))


def point(r):
    d, n = cap(r), int(r.match_info['n'])
    if not 0 <= n < len(d['points']): raise ValueError('Point not found')
    return n


@need('operator')
async def cap_packets(r): return J(await off(C.packets, r.match_info['cid'], point(r)))


@need('operator')                      # pcap에는 업무 데이터가 들어 있을 수 있어 캡처 권한자만 다운로드한다
async def cap_file(r):
    n = point(r); p = C.path(r.match_info['cid'], n); S.audit(r['u']['name'], 'capture.download', id=r.match_info['cid'], point=n)
    if not os.path.exists(p): raise ValueError('File not found')
    return web.FileResponse(p, headers={'Content-Disposition': 'attachment; filename="%s-%02d.pcap"' % (r.match_info['cid'], n), 'Content-Type': 'application/vnd.tcpdump.pcap'})


@need('operator')
async def cap_zip(r):
    d = cap(r); S.audit(r['u']['name'], 'capture.case', id=d['id']); p = os.path.join(C.dir, d['id'], 'case.zip')
    def mk():
        with zipfile.ZipFile(p, 'w', zipfile.ZIP_DEFLATED) as z:
            cm = C.compare(d['id']); P_ = d['points']
            z.writestr('00-points.csv', csv_text(['No', 'Point', 'Filter', 'Packets', 'Missing here (seen at another point)', 'File'], [[n + 1, q.get('name', ''), q.get('expr', ''), (cm.get('pk') or [''] * len(P_))[n], cm['miss'][n] if n < len(cm['miss']) else '', '%02d_%s.pcap' % (n + 1, fname(q.get('name', ''))[:60])] for n, q in enumerate(P_)]))
            z.writestr('10-comparison.csv', csv_text(['Verdict', 'Reason'], [[cm.get('verdict', ''), cm.get('why', '')]]) + csv_text(['Source', 'Destination', 'Protocol'] + ['%d. packets' % (n + 1) for n in range(len(P_))] + ['%d. missing' % (n + 1) for n in range(len(P_))], [[x['src'], x['dst'], x['proto']] + x['n'] + x['miss'] for x in cm['rows']]))
            for n, q in enumerate(P_):
                if os.path.exists(C.path(d['id'], n)): z.write(C.path(d['id'], n), '%02d_%s.pcap' % (n + 1, fname(q.get('name', ''))[:60]))
    await off(mk); return web.FileResponse(p, headers={'Content-Disposition': "attachment; filename*=UTF-8''%s.zip" % urllib.parse.quote(fname('VitalOne-capture', d.get('name') or '', time.strftime('%Y-%m-%d_%H%M%S', time.localtime(d.get('t', time.time())))))})


@need('admin')
async def conf_get(r):
    if FAB and not S.get('cms'):      # vCenter와 NSX 연결을 아직 확인한 적이 없으면 지금 확인한다(동기화 전에도 통합 화면이 맞게 보이도록)
        try: await off(FAB.map_vcs)
        except Exception: pass
    c = S.get('target') or {}; return J(dict({k: ('' if k in SECRET else c.get(k, '')) for k in KEYS}, same_edge=c.get('same_edge', True), saved=[k for k in SECRET if c.get(k)], vcenters=[{k: v.get(k) for k in ('id', 'addr', 'user', 'verify', 'name', 'desc', 'off', 'fp')} for v in c.get('vcenters') or []], nsxs=[{k: v.get(k) for k in ('id', 'manager', 'nsx_user', 'verify', 'name', 'desc', 'off', 'fp')} for v in c.get('nsxs') or []], vcmap=S.get('vcmap') or {}, cms=S.get('cms') or {}, nsx_max=ff.L['nsx']))


def okaddr(a): return bool(a) and all(ch.isalnum() or ch in '.-' for ch in a)


def commit(r, c, what):
    if C.run: raise ValueError('Try again after the capture finishes')
    p = os.path.join(S.root, 'tree.json')
    if os.path.exists(p) and (S.get('target') or {}).get('manager') != c.get('manager'): os.unlink(p)
    if len(c.get('vcenters') or []) > ff.L['vcs']: raise ValueError('This size (%s) allows %d registered vCenters' % (ff.L['name'], ff.L['vcs']))
    S.put('target', c); load(); S.audit(r['u']['name'], 'source.' + what, manager=c.get('manager', ''))


@need('admin')
async def conf_put(r):
    """NSX와 장비 계정. 보낸 항목만 바꾸고, 암호를 비우면 저장된 값을 쓴다."""
    b, old = await r.json(), S.get('target') or {}
    c = dict(old); c.update({k: b[k] for k in KEYS if k in b and (b[k] or k not in SECRET)})
    for k in b.get('clear') or []:
        if k in ('edge_pw', 'edge_root_pw', 'host_pw', 'overrides'): c[k] = ''
    if not okaddr(c.get('manager')): raise ValueError('Check the NSX Manager address')
    if c['manager'] != old.get('manager') and not b.get('nsx_pw'): raise ValueError('Enter the password again when the Manager address changes')
    for n, l in enumerate((c.get('overrides') or '').splitlines(), 1):
        w = l.split(None, 2)
        try: ipaddress.ip_address(w[1]); good = len(w) == 3 and w[0] in ('edge', 'edgeroot', 'host')
        except (ValueError, IndexError): good = False
        if l.strip() and not good: raise ValueError('Per-device passwords line %d is not valid (type IP password)' % n)
    if C.run: raise ValueError('Try again after the capture finishes')
    f = Fabric(S, c)
    try: v = await off(f.nsx.get, '/api/v1/node')
    finally: f.close()
    commit(r, c, 'nsx'); return J({'ok': 1, 'version': v.get('product_version')})


@need('admin')
async def validate(r):
    """저장하지 않고 연결만 확인한다. 인증서를 함께 돌려주어 사람이 확인하게 한다."""
    b, c = await r.json(), S.get('target') or {}; a = b.get('addr')
    if not okaddr(a) or not b.get('user'): raise ValueError('Check the address and username')
    cert = await off(peer, a); v = next((x for x in c.get('vcenters') or [] if x['id'] == b.get('id')), None)
    if b.get('type') == 'vcenter':
        pw = b.get('pw') or (v['pw'] if v and v['addr'] == a and v['user'] == b['user'] else '')
        if not pw: raise ValueError('Enter the password')
        x = VC({'addr': a, 'user': b['user'], 'pw': pw, 'verify': b.get('verify')}); await off(x.login); i = await off(x.inventory); await off(x.close); return J({'cert': cert, 'name': x.name, 'found': 'Hosts %d, VMs %d, datastores %d' % (len(i['hosts']), len(i['vms']), len(i['ds']))})
    n2 = next((x for x in c.get('nsxs') or [] if x['id'] == b.get('id')), None)
    pw = b.get('pw') or (n2['nsx_pw'] if n2 and n2['manager'] == a and n2['nsx_user'] == b['user'] else c.get('nsx_pw') if c.get('manager') == a and c.get('nsx_user') == b['user'] else '')
    if not pw: raise ValueError('Enter the password')
    f = Fabric(S, {'manager': a, 'nsx_user': b['user'], 'nsx_pw': pw, 'verify': b.get('verify')})
    try: n = await off(f.nsx.get, '/api/v1/node'); t = await off(f.nsx.all, '/api/v1/transport-nodes')
    except RuntimeError as e: raise ValueError('Incorrect username or password' if ' 401 ' in str(e) or ' 403 ' in str(e) else str(e))
    finally: f.close()
    k = [(x.get('node_deployment_info') or {}).get('resource_type') for x in t]; return J({'cert': cert, 'name': 'NSX ' + str(n.get('product_version')), 'found': 'Edges %d, hosts prepared for NSX %d' % (k.count('EdgeNode'), k.count('HostNode'))})


@need('admin')
async def nsx_put(r):
    """두 번째 NSX Manager부터(인스턴스). 첫 NSX는 conf_put. 추가 · 수정 · 삭제 · 중지(off)."""
    b, c = await r.json(), dict(S.get('target') or {}); L = [dict(v) for v in c.get('nsxs') or []]
    if not c.get('manager'): raise ValueError('Register the first NSX Manager first')
    v = next((x for x in L if x['id'] == b.get('id')), None)
    if 'off' in b and v and 'manager' not in b: v['off'] = bool(b['off'])
    elif b.get('delete'):
        L = [x for x in L if x['id'] != b.get('id')]; p_ = os.path.join(S.root, 'tree-n%s.json' % b.get('id'))
        if os.path.exists(p_): os.unlink(p_)
    else:
        a = str(b.get('manager') or '').strip()
        if not okaddr(a) or not b.get('nsx_user'): raise ValueError('Check the NSX Manager address and username')
        if not b.get('nsx_pw') and (not v or v['manager'] != a): raise ValueError('Enter the password')
        if a == c['manager'] or any(x['manager'] == a and x['id'] != (v or {}).get('id') for x in L): raise ValueError('This NSX Manager is already registered')
        if not v and 1 + len(L) >= ff.L['nsx']: raise ValueError('This size (%s) allows %d NSX Managers' % (ff.L['name'], ff.L['nsx']))
        used = {x['id'] for x in L}; nid = v['id'] if v else next(str(i) for i in range(2, 100) if str(i) not in used)
        n = {'id': nid, 'manager': a, 'nsx_user': b['nsx_user'], 'nsx_pw': b.get('nsx_pw') or v['nsx_pw'], 'verify': bool(b.get('verify')), 'name': str(b.get('name') or a)[:80], 'desc': str(b.get('desc') or '')[:300], 'fp': b.get('fp') or '', 'off': bool(v and v.get('off'))}
        f = Fabric(S, dict(c, manager=a, nsx_user=n['nsx_user'], nsx_pw=n['nsx_pw'], verify=n['verify'], fp=n['fp'], vcenters=[]), 'probe~')
        try: ver = await off(f.nsx.get, '/api/v1/node')
        except RuntimeError as e: raise ValueError('Incorrect username or password' if ' 401 ' in str(e) or ' 403 ' in str(e) else str(e))
        finally: f.close()
        L = [y for y in L if y['id'] != nid] + [n]
    c['nsxs'] = L; commit(r, c, 'nsx-instance')
    if FAB:
        try: await off(FAB.map_vcs)
        except Exception: pass
    return J({'ok': 1})


@need('admin')
async def vc_put(r):
    b, c = await r.json(), dict(S.get('target') or {}); L = [dict(v) for v in c.get('vcenters') or []]
    if not c.get('manager'): raise ValueError('Register NSX Manager first')
    v = next((x for x in L if x['id'] == b.get('id')), None)
    if 'off' in b and v and 'addr' not in b: v['off'] = bool(b['off'])
    elif b.get('delete'): L = [x for x in L if x['id'] != b.get('id')]
    else:
        if not okaddr(b.get('addr')) or not b.get('user'): raise ValueError('Check the vCenter address and username')
        if not b.get('pw') and (not v or v['addr'] != b['addr']): raise ValueError('Enter the password')
        n = {'id': v['id'] if v else secrets.token_hex(4), 'addr': b['addr'], 'user': b['user'], 'pw': b.get('pw') or v['pw'], 'verify': bool(b.get('verify')), 'name': str(b.get('name') or b['addr'])[:80], 'desc': str(b.get('desc') or '')[:300], 'fp': b.get('fp') or '', 'off': bool(v and v.get('off'))}
        if any(x['addr'] == n['addr'] and x['id'] != n['id'] for x in L): raise ValueError('This vCenter is already registered')
        x = VC(n); await off(x.login); await off(x.close); L = [y for y in L if y['id'] != n['id']] + [n]
    c['vcenters'] = L; commit(r, c, 'vcenter')
    if FAB:
        try: await off(FAB.map_vcs)
        except Exception: pass
    return J({'ok': 1})


@need('operator')
async def unlock(r):
    b = await r.json(); f = await ready(); k = b.get('kind'); ips = {x['ip'] for x in f.tree_['edges' if k in ('edge', 'edgeroot') else 'hosts']}
    if k not in ('edge', 'edgeroot', 'host') or b.get('ip') not in ips or not b.get('pw'): raise ValueError('Check the device and password')
    u = (b.get('user') or 'admin') if k == 'edge' else 'root'
    try: await off(f.unlock, k, b['ip'], u, b['pw'])
    except Exception as e: raise ValueError('Login failed: %s' % e)
    S.audit(r['u']['name'], 'unlock', kind=k, ip=b['ip']); return J({'ok': 1})


@need('admin')
async def devlogin(r):
    f = await ready()
    if r.method == 'POST':
        n = await off(f.forget); S.audit(r['u']['name'], 'device logins forgotten', n=n); return J({'forgot': n})
    return J({'n': sum(v[2] > time.time() for v in f.mem.values()), 'days': 30})


CORE, CORESTOP = {}, {}   # Edge Cores 화면이 읽는 중인 Edge(브라우저가 주기적으로 묻는다): 실행 중인 작업에 보이고 거기서 멈출 수 있게


def core_live(): now = time.time(); [CORE.pop(k) for k, v in list(CORE.items()) if now - v['t'] > 40]; return CORE


@need('viewer')
async def edgecores(r):
    x = target(r)
    if x['kind'] != 'edge' or x.get('error'): raise ValueError('Select an Edge')
    k_ = (x['id'], r['u']['name'])
    if r.query.get('bye'): CORE.pop(k_, None); return J({'ok': 1})
    if CORESTOP.pop(k_, None): CORE.pop(k_, None); return J({'stopped': 'Stopped in Running Tasks'})
    c_ = CORE.get(k_) or {'since': time.time()}; c_['t'] = time.time(); CORE[k_] = c_
    t0 = time.time(); d = await off(inspect_.cores, fab().of(x), x); await off(lambda: REC.put('core', x['id'], x['name'], r['u']['name'], {k: d[k] for k in ('dp', 'svc', 'proc', 'group', 'mem') if k in d}, since=t0)); return J(d)


@need('viewer')
async def iplist(r):
    """자동 완성용 — NSX가 아는 VM IP, VIP, DNAT 공개 IP"""
    f = await ready()
    if not r.query.get('run'): return J(cached('ips') or [{'v': x['ip'], 't': x['name'] + '  ' + x['ip'], 's': 'VM'} for x in list(f.idx.values()) if x['kind'] == 'vm' and x.get('ip') and ':' not in x['ip']])
    def go():
        T = f.topo(); vm = T.vm; o = []
        for v in T.vif:
            m = vm.get(v['owner_vm_id'], {})
            for y in v.get('ip_address_info', []): o += [{'v': i, 't': m.get('display_name', '') + '  ' + i, 's': 'VM · ' + (m.get('source') or {}).get('target_display_name', '')} for i in y.get('ip_addresses', []) if ':' not in i]
        for v in T.vs: o.append({'v': v['ip_address'], 't': v['display_name'] + '  ' + v['ip_address'], 's': 'VIP · port ' + ','.join(v.get('ports', [])) + ('' if v.get('enabled', True) else ' · Off'), 'p': (v.get('ports') or [''])[0]})
        for n in T.nat:
            if n.get('destination_network') and n.get('action') in ('DNAT', 'REFLEXIVE'): o.append({'v': n['destination_network'].split('/')[0], 't': n['display_name'] + '  ' + n['destination_network'], 's': 'Public IP → ' + str(n.get('translated_network'))})
        seen = set(); return cached('ips', [x for x in o if not ((x['v'], x['t']) in seen or seen.add((x['v'], x['t'])))])
    return J(await off(go))


@need('operator')
async def capneed(r): b = await r.json(); return J((await ready()).need(b.get('ids') or []))


def pkfile(r):
    d = cap(r); n = r.match_info['n']
    if d['state'] == 'running': raise ValueError('Analysis is available after the capture finishes')
    fs = [(i, C.path(d['id'], i)) for i in range(len(d['points'])) if os.path.exists(C.path(d['id'], i)) and os.path.getsize(C.path(d['id'], i)) > 24]
    if n == 'all':
        if not fs: raise ValueError('No packets')
        return fs, [p['name'] for p in d['points']]
    p = C.path(d['id'], point(r))
    if not os.path.exists(p): raise ValueError('File not found')
    return p, None


@need('operator')
async def pk(r):
    w, q = r.match_info['w'], dict(r.query); p, names = await off(pkfile, r)
    if w == 'list': return J(await off(pkt.lst, p, q))
    if w == 'stats': return J(await off(pkt.mstats, p, names, q['k'], q.get('f', '')) if names else await off(pkt.stats, p, q['k'], q.get('f', '')))
    if w == 'counts': return J(await off(pkt.counts, [x for _, x in p] if names else [p], json.load(open(os.path.join(STATIC, 'pkfilters.json'))), q.get('f', '')))
    if w == 'check':
        try: await off(pkt.check, p[0][1] if names else p, q.get('f', '')); return J({'ok': True})
        except (ValueError, RuntimeError) as e: return J({'ok': False, 'error': str(e)})
    if names: p = next((x for i, x in p if str(i) == q.get('pt')), None)
    if not p: raise ValueError('Point not found')
    if w == 'detail': return J(await off(pkt.detail, p, q['no']))
    if w == 'follow': S.audit(r['u']['name'], 'packet.follow', id=r.match_info['cid']); return J(await off(pkt.follow, p, q.get('p', 'tcp'), q['s']))
    raise ValueError('Unknown function')


@need('operator')
async def pk_up(r):
    """PC에 있는 pcap을 올려 분석한다."""
    name = ''.join(c for c in r.query.get('name', 'capture.pcap') if c.isalnum() or c in '.-_ ()')[:80] or 'capture.pcap'
    fd, tmp = tempfile.mkstemp(dir=C.dir); n = 0
    try:
        with os.fdopen(fd, 'wb') as f:
            async for b in r.content.iter_chunked(1 << 18):
                n += len(b)
                if n > 200 << 20: raise ValueError('Up to 200 MB can be uploaded')
                f.write(b)
        h = open(tmp, 'rb').read(4)
        if h not in (b'\xd4\xc3\xb2\xa1', b'\xa1\xb2\xc3\xd4', b'\x4d\x3c\xb2\xa1', b'\xa1\xb2\x3c\x4d', b'\x0a\x0d\x0d\x0a'): raise ValueError('Not a pcap or pcapng file')
        return J({'id': await off(C.add_file, r['u']['name'], name, tmp)})
    finally:
        if os.path.exists(tmp): os.unlink(tmp)


LOGMAX, LIVEMAX = 3600, 4 * 3600      # 장비에서 도는 것의 상한(초)
SDEF = {'banner': '', 'session_h': 8, 'pw_min': 10, 'lock_n': 5, 'lock_min': 5, 'keep': 200, 'keep_days': 30, 'rec_days': 30, 'audit_days': 365, 'cap_secs': 15, 'cap_snap': 256, 'record': 1, 'idle_s': 60, 'live_min': 0, 'term_on': 0, 'term_idle': 15}
SLIM = {'session_h': (1, 24), 'pw_min': (10, 64), 'lock_n': (3, 10), 'lock_min': (1, 60), 'keep': (10, 1000), 'keep_days': (1, 365), 'rec_days': (1, 365), 'audit_days': (30, 1095), 'cap_secs': (1, 300), 'record': (0, 1), 'idle_s': (15, 600), 'live_min': (0, 1440), 'term_on': (0, 1), 'term_idle': (5, 60)}


def sett():
    st = S.get('settings') or {}; c = dict(SDEF, **st)
    if not st.get('m15'): c['live_min'] = 0      # 1.5: 실시간은 사용자가 멈출 때까지(예전에 저장한 10분 자동 멈춤을 없앤다)
    return c


@need('viewer')
async def set_get(r): return J(dict(sett(), live_max=ff.L['live']))


@need('admin')
async def set_put(r):
    b, c = await r.json(), sett(); c['m15'] = 1
    for k, (lo, hi) in SLIM.items():
        if k in b:
            v = int(b[k])
            if not lo <= v <= hi: raise ValueError('%s must be %d to %d' % (k, lo, hi))
            c[k] = v
    if 'banner' in b: c['banner'] = str(b['banner'])[:500]
    if 'cap_snap' in b and int(b['cap_snap']) in (256, 1600, 65535): c['cap_snap'] = int(b['cap_snap'])
    S.put('settings', c); S.audit(r['u']['name'], 'settings', **{k: b[k] for k in b if k in SDEF and k != 'banner'}); return J(c)


async def banner(r): return J({'banner': sett()['banner']})


@need('admin')
async def tls(r):
    """인증서 교체. 키와 짝이 맞는지 먼저 확인하고, 다음 서비스 시작부터 적용한다."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization as se
    cp, kp = os.path.join(S.root, 'tls.crt'), os.path.join(S.root, 'tls.key')
    if r.method == 'POST':
        b = await r.json()
        with tempfile.TemporaryDirectory(dir=S.root) as d:
            a, k = os.path.join(d, 'c'), os.path.join(d, 'k'); open(a, 'w').write(b['crt']); open(k, 'w').write(b['key']); os.chmod(k, 0o600)
            try: ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(a, k)
            except ssl.SSLError as e: raise ValueError('The certificate and key do not match: %s' % e.reason)
            os.replace(a, cp); os.replace(k, kp)
        S.audit(r['u']['name'], 'tls.replace')
    c = x509.load_pem_x509_certificate(open(cp, 'rb').read()); return J({'subject': c.subject.rfc4514_string(), 'issuer': c.issuer.rfc4514_string(), 'until': c.not_valid_after_utc.timestamp()})


@need('admin')
async def about(r):
    import shutil, platform
    u = shutil.disk_usage(S.root); n = sum(os.path.getsize(os.path.join(a, f)) for a, _, fs in os.walk(C.dir) for f in fs)
    v = await off(lambda: pkt.run(['-v']).split('\n')[0]) if pkt.TS else 'None'
    return J({'version': VER, 'python': platform.python_version(), 'tshark': v, 'disk_free': u.free, 'disk_total': u.total, 'caps': len(S.q('select id from cap')), 'cap_bytes': n, 'up': time.time() - T0, 'objects': len(FAB.idx) if FAB else 0, 'ff': ff.L, 'rec': REC.used(), 'recq': REC.quota(), 'cpu': os.cpu_count()})


@need('admin')
async def bundle(r):
    """지원용 묶음 — 암호, 세션, pcap은 넣지 않는다."""
    S.audit(r['u']['name'], 'support.bundle'); b = io.BytesIO(); c = S.get('target') or {}
    with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('config.json', json.dumps({k: c.get(k) for k in ('manager', 'nsx_user', 'edge_user', 'same_edge', 'verify')} | {'vcenters': [{k: v.get(k) for k in ('addr', 'user')} for v in c.get('vcenters') or []], 'settings': sett(), 'version': VER}, ensure_ascii=False, indent=1))
        z.writestr('audit.json', json.dumps(S.q('select * from audit order by t desc limit 2000'), ensure_ascii=False, indent=1)); z.writestr('users.json', json.dumps(S.users(), ensure_ascii=False, indent=1))
        if FAB and FAB.tree_: z.writestr('nodes.json', json.dumps([{k: x.get(k) for k in ('name', 'kind', 'ip', 'via', 'why', 'nossh', 'error', 'version')} for x in FAB.tree_['edges'] + FAB.tree_['hosts']], ensure_ascii=False, indent=1))
    return web.Response(body=b.getvalue(), headers={'Content-Disposition': 'attachment; filename="vitalone-support-%s.zip"' % time.strftime('%Y%m%d-%H%M%S'), 'Content-Type': 'application/zip'})


@need('viewer')
async def examples(r):
    """통신 진단 예시 — 지금 NSX에 있는 VM, VIP, 공개 IP로 만든다."""
    f = await ready()
    if not r.query.get('run'): return J(cached('ex') or [])
    def go():
        T = f.topo(); q = lambda t: {'Segment': T.seg, 'LBVirtualServer': T.vs, 'PolicyNatRule': T.nat}[t]; ip4 = lambda a: next((i for i in a if ':' not in i and not i.startswith('169.254')), None)
        vm = T.vm; net, M = [], {}
        for g in q('Segment'):
            for u in g.get('subnets') or []:
                try: net.append((ipaddress.ip_network(u.get('network') or u['gateway_address'], False), g.get('display_name')))
                except (KeyError, ValueError): pass
        for v in T.vif[:3000]:
            m = vm.get(v['owner_vm_id'], {}); i = ip4([a for y in v.get('ip_address_info', []) for a in y.get('ip_addresses', [])])
            if i and m.get('power_state') == 'VM_RUNNING' and i not in M: M[i] = (m.get('display_name'), next((n for w, n in net if ipaddress.ip_address(i) in w), None))
        ext = next((i for i, (n, g) in M.items() if not g and re.search('client|test|pc|jump', n or '', re.I)), None) or next((i for i, (n, g) in M.items() if not g), None); ins = [i for i in M if M[i][1]]; src = ext or (ins[0] if ins else None); o = []
        def add(t, a, b, p, w):
            if a and b and len(o) < 8: o.append({'t': t, 'src': a, 'dst': b, 'port': str(p or ''), 'proto': 'tcp' if p else 'icmp', 's': w})
        vs = q('LBVirtualServer'); on = [v for v in vs if v.get('enabled', True)]; vip = {v['ip_address']: v for v in vs}
        for n in [n for n in q('PolicyNatRule') if n.get('action') == 'DNAT' and n.get('enabled', True) and n.get('destination_network')][:20]:
            d = n['destination_network'].split('/')[0]; v = vip.get(str(n.get('translated_network')).split('/')[0])
            if v and v in on: add('Access the public IP from outside', src, d, v['ports'][0], 'Through DNAT and LB to the server'); break
        for v in on[:2]: add('Access the LB VIP', src, v['ip_address'], (v.get('ports') or [''])[0], v['display_name'])
        seg = {}
        for i in ins: seg.setdefault(M[i][1], []).append(i)
        for k in seg.values():
            if len(k) > 1: add('Within the same segment', k[0], k[1], '', '%s → %s' % (M[k[0]][0], M[k[1]][0])); break
        k = list(seg.values())
        for a, b in list(zip(k, k[1:]))[:2]: add('To another segment', a[0], b[0], '', '%s → %s' % (M[a[0]][0], M[b[0]][0]))
        for v in [v for v in vs if not v.get('enabled', True)][:1]: add('Check a disabled VIP', src, v['ip_address'], (v.get('ports') or [''])[0], v['display_name'] + ' is disabled: expected result')
        return cached('ex', o)
    return J(await off(go))


def adet(d):
    try: return '  ·  '.join('%s: %s' % (k, ', '.join(map(str, v)) if isinstance(v, list) else v) for k, v in json.loads(d).items() if v not in ('', None))[:240]
    except Exception: return d[:160]


def myips():
    """이 어플라이언스의 주소(VitalOne 자신이 장비에 로그인한 기록을 가려내려고)"""
    o = set()
    try:
        for x in socket.getaddrinfo(socket.gethostname(), None): o.add(x[4][0])
    except OSError: pass
    T = []; nets = set()
    for x in (list(FAB.idx.values()) if FAB else []):          # 장비 쪽에서 보이는 이 어플라이언스 주소는 경로(인터페이스)마다 다르다
        ip = x.get('ip') or ''
        if x.get('kind') in ('host', 'edge', 'mgr') and ip.count('.') == 3 and ip.rsplit('.', 1)[0] not in nets: nets.add(ip.rsplit('.', 1)[0]); T.append(ip)
    try:
        import subprocess
        for l in subprocess.run(['ip', '-o', '-4', 'addr'], capture_output=True, text=True, timeout=3).stdout.splitlines():
            m = re.search(r'inet (\d+\.\d+\.\d+\.\d+)', l)
            if m: o.add(m.group(1))
    except Exception: pass
    for h in ([v.c['addr'] for v in (FAB.vcs.values() if FAB else [])][:3] + T[:20]):
        try:
            k = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); k.connect((h, 443)); o.add(k.getsockname()[0]); k.close()
        except OSError: pass
    return {x for x in o if x not in ('127.0.0.1', '::1')}


CHG = {}          # 변경 이력 읽기: 사용자별 진행 건수와 멈춤 신호


@need('viewer')
async def changes_stop(r):
    p = CHG.get(r['u']['name'])
    if p: p['stop'] = True
    return J({'ok': 1})


@need('viewer')
async def changes_prog(r): return J({'n': (CHG.get(r['u']['name']) or {}).get('n', 0)})


@need('viewer')
async def changes(r):
    """최근 변경과 알람 — vCenter 이벤트, NSX 설정 변경, NSX 알람, 이 프로그램의 작업을 한 시간축으로 모은다."""
    f = await ready(); mn = min(10080, max(5, int(r.query.get('min', 60)))); now = time.time(); a = now - mn * 60; out, err = [], []; own = r.query.get('own') == '1'; me_ = myips(); hid = [0]
    u_ = r['u']['name']; P_ = CHG[u_] = {'stop': False, 'n': 0}
    def vc(i, v):
        v.cut = 0; E = v.events(a, now + 5, stop=lambda: P_['stop'], prog=lambda n: P_.__setitem__('n', P_['n'] + n))
        if v.cut: err.append('vCenter %s: more than 100,000 events in this range; only the oldest 100,000 are shown. Choose a shorter range' % (v.c.get('name') or v.c['addr']))
        for e in E:
            x = e['k'].lower(); sev = 'bad' if 'problem' in x or 'error' in e['s'] or 'lost' in x or 'disconnected' in x or 'fail' in x else 'warn' if 'alarm' in x or 'warning' in e['s'] else 'info'
            if 'alarm' in x: sev = 'ok' if re.search(r'\bto (green|gray)\b', e['m'], re.I) else 'bad' if re.search(r'\bto red\b', e['m'], re.I) else 'warn'      # 알람 상태 변경은 바뀐 뒤 색으로 판정한다(Gray → Green은 정상 복귀)
            if not own and re.search(r'ssh|shell|logged (in|out)|login|logout', e['m'], re.I) and any(ip in e['m'] for ip in me_): hid[0] += 1; continue      # VitalOne 이 장비에 로그인한 기록
            out.append({'t': calendar.timegm(time.strptime(e['t'], '%Y-%m-%dT%H:%M:%S')), 'src': 'vCenter', 'sev': sev, 'kind': 'Alarm' if 'alarm' in x else 'Change' if re.search(r'(reconfigured|created|removed|renamed|added|deleted|migrated|relocated|config)', x) else 'Event', 'obj': e['o'], 'raw': 1, 'msg': e['m'], 'who': e['u']})
    many = len(f.fabs) > 1; src = lambda g: 'NSX ' + f.name(g) if many else 'NSX'
    def nsx(g):
        J_ = g.nsx.get('/policy/api/v1/search/query', params={'query': '_last_modified_time:[%d TO *]' % (a * 1000), 'page_size': 1000, 'sort_by': '_last_modified_time', 'sort_ascending': 'false'})
        if J_.get('cursor') and (J_.get('result_count') or 0) > 1000: err.append('%s: %d changes in this range; only the latest 1,000 are shown. Choose a shorter range' % (src(g), J_['result_count']))
        for x in J_.get('results', []):
            k = x.get('resource_type', '')
            if 'Alarm' in k or x.get('_last_modified_user') in ('system', 'nsx_policy') and k in ('VirtualMachine', 'DiscoveredNode', 'VirtualNetworkInterface'): continue
            ad = abs(x.get('_last_modified_time', 0) - x.get('_create_time', 0)) < 2000
            out.append({'t': x['_last_modified_time'] / 1000, 'src': src(g), 'sev': 'info', 'kind': 'Change', 'obj': x.get('display_name', ''), 'msg': '%s %s' % (k, 'Created' if ad else 'Change'), 'who': x.get('_last_modified_user', '')})
    def al(g):
        seen = set(); L = []
        for x in g.nsx.all('/api/v1/alarms?after=%d' % (a * 1000)) + g.nsx.all('/api/v1/alarms?status=OPEN') + g.nsx.all('/api/v1/alarms?status=ACKNOWLEDGED'):   # 기간 안에 보고된 것 + 기간 전부터 열려 있는 것
            k = x.get('id') or id(x)
            if k not in seen: seen.add(k); L.append(x)
        for x in L:
            t0_ = ((x.get('resolved_time') if x.get('status') == 'RESOLVED' else 0) or x.get('last_reported_time') or x.get('_last_modified_time') or 0) / 1000      # 해결된 알람은 해결된 시각에 놓는다
            pre = ''
            if t0_ < a: pre = 'Still open, first reported %s UTC.' % time.strftime('%Y-%m-%d %H:%M', time.gmtime(t0_)); t0_ = a
            out.append({'t': t0_, 'src': src(g), 'sev': 'ok' if x.get('status') == 'RESOLVED' else 'bad' if x.get('severity') in ('CRITICAL', 'HIGH') else 'warn', 'kind': 'Alarm', 'obj': inspect_._nn(g, x.get('node_display_name') or x.get('entity_id', '')), 'pre': pre, 'raw': 1, 'msg': '%s — %s%s' % (x.get('event_type_display_name') or x.get('event_type'), inspect_._un(f, x.get('summary') or x.get('description', '')), ' (resolved)' if x.get('status') == 'RESOLVED' else ''), 'who': ''})
    def app_():
        if not own: hid[0] += S.q('select count(*) n from audit where t>? and what!=?', a, 'login')[0]['n']; return
        for x in S.q('select * from audit where t>? order by t desc limit 300', a):
            if x['what'] not in ('login',): out.append({'t': x['t'], 'src': 'VitalOne', 'sev': 'info', 'kind': 'Action', 'obj': '', 'msg': x['what'] + '  ' + adet(x['detail']), 'aw': x['what'], 'ad': x['detail'], 'who': x['who']})
    def go():
        js_ = [(src(g) + ' change', nsx, (g,)) for g in f.fabs if g.tree_ or g is f.fabs[0]] + [(src(g) + ' alarms', al, (g,)) for g in f.fabs if g.tree_ or g is f.fabs[0]] + [('Action', app_, ())] + [('vCenter ' + v.c['addr'], vc, (i, v)) for i, v in f.vcs.items()]
        for n, j in [(n, f.pool.submit(fn, *k)) for n, fn, k in js_]:
            try: j.result(90)
            except Exception as e: err.append('%s: %s' % (n, str(e) or 'no answer within 90 s. Choose a shorter range'))
        out.sort(key=lambda z: -z['t']); return {'rows': out[:5000], 'total': len(out), 'err': err, 'hidden': hid[0]}
    try: res = await off(go)
    finally: CHG.pop(u_, None)
    if P_['stop']: res['err'].insert(0, 'Stopped by you. Only what was read before stopping is shown.')
    return J(res)


LOGS = {'edge': [('syslog', 'syslog', '/var/log/syslog'), ('kern', 'kern.log', '/var/log/kern.log'), ('auth', 'auth.log', '/var/log/auth.log')], 'host': [('vmk', 'vmkernel', '/var/log/vmkernel.log'), ('vob', 'vobd', '/var/log/vobd.log'), ('hostd', 'hostd', '/var/log/hostd.log'), ('nsx', 'nsx-syslog', '/var/log/nsx-syslog.log'), ('dfw', 'dfwpktlogs', '/var/log/dfwpktlogs.log')]}


@need('viewer')
async def dcmd_cat(r):
    """Device Commands 목록과 인자 설명"""
    return J({'cat': [{'dev': d, 'cat': c, 'cmd': m, 'd': t} for d, c, m, t in cmdlib.CAT], 'args': cmdlib.ARGS})


@need('operator')
async def dcmd_args(r):
    """인자 자동 채움 값. 호스트는 조회 명령 한 번으로 vmnic, TEP vmk, 포트, DFW 필터를 읽는다. Edge는 인벤토리에서."""
    x = target(r)
    if x['kind'] == 'edge':
        K = x.get('children') or []
        return J({'pport': [[c['name'], 'Fast path port'] for c in K if c.get('kind') == 'pport'],
                  'lif': [[c['lif'], '%s / %s' % (g['name'], c['name'])] for g in K for c in g.get('children') or [] if c.get('lif')]})
    if x['kind'] != 'host': raise ValueError('Select an Edge or a host')
    o = await off(lambda: fab().pick(x).ssh('host', x['ip']).run(cmdlib.GATHER, timeout=40))
    return J(cmdlib.host_args(o))


@need('operator')
async def dcmd(r):
    """Edge root, ESX root 조회 명령. 허용한 프로그램의 읽기 동작만 실행한다(cmdlib.check)."""
    b = await r.json(); x = (await ready()).idx.get(str(b.get('id')))
    if not x or x['kind'] not in ('edge', 'host'): raise ValueError('Select an Edge or a host')
    c = cmdlib.check(x['kind'], str(b.get('cmd', ''))); S.audit(r['u']['name'], 'dev.cmd', device=x['name'], cmd=c); t = time.time()
    o = await off(lambda: fab().pick(x).ssh('edgeroot' if x['kind'] == 'edge' else 'host', x['ip']).run(c, timeout=70))
    return J({'out': o[-2000000:], 'cost': round(time.time() - t, 2), 'cmd': c})


@need('operator')
async def numarate(r):
    """호스트 NUMA 이동 측정: 정한 시간 동안 VM별 이동 횟수 추이와 판정(조회 명령만)"""
    import numa
    b = await r.json(); x = (await ready()).idx.get(str(b.get('id')))
    if not x or x['kind'] != 'host': raise ValueError('Select a host')
    secs = max(30, min(600, int(b.get('secs', 60)))); step = 10 if secs <= 300 else 20
    S.audit(r['u']['name'], 'numa.rate', host=x['name'], seconds=secs)
    o = await off(lambda: fab().pick(x).ssh('host', x['ip']).run(numa.rate_cmd(secs, step), timeout=secs + 40))
    return J(numa.rate(o))


TERMS, TERMMAX = {}, 4 * 3600          # 웹 터미널 세션. 한 세션은 최대 4시간
TERMK = {'edge': 'Edge CLI (admin)', 'edgeroot': 'Edge root', 'host': 'ESX root', 'mgr': 'NSX Manager CLI (admin)'}


def termdir():
    d = os.path.join(S.root, 'term'); os.makedirs(d, mode=0o700, exist_ok=True); return d


@need('admin')
async def term(r):
    """웹 SSH 터미널. 설정에서 켠 경우에만 admin이 연다. 입력한 줄은 감사 로그에, 화면 전체는 세션 기록 파일에 남긴다."""
    st_ = sett()
    if not st_.get('term_on'): raise ValueError('The terminal is turned off. An administrator can turn it on in Administration › Settings')
    x = target(r); k = r.query.get('login', '')
    if k not in {'edge': ('edge', 'edgeroot'), 'host': ('host',), 'mgr': ('mgr',)}.get(x['kind'], ()): raise ValueError('This login cannot be used for this device')
    cols, rows = max(40, min(400, int(r.query.get('cols', 120)))), max(10, min(200, int(r.query.get('rows', 32))))
    ws = web.WebSocketResponse(heartbeat=20, max_msg_size=1 << 20); await ws.prepare(r)
    sid, who, idle = secrets.token_hex(4), r['u']['name'], st_['term_idle'] * 60
    fn = os.path.join(termdir(), '%s-%s-%s.log' % (time.strftime('%Y%m%d-%H%M%S'), re.sub(r'[^\w.-]', '_', x['name'])[:40], sid))
    T = TERMS[sid] = {'id': sid, 'dev': x['name'], 'login': TERMK[k], 'who': who, 'since': time.time(), 'last': time.time(), 'stop': False, 'file': os.path.basename(fn), 'ch': None}
    S.audit(who, 'term.open', device=x['name'], login=TERMK[k], session=sid); L = asyncio.get_running_loop(); q = asyncio.Queue(4000)
    def put(m):
        try: q.put_nowait(m)
        except asyncio.QueueFull: pass
    def work():
        s = ch = None; lf = open(fn, 'ab')
        try:
            g = fab().pick(x)
            if k == 'mgr': import devices; s = devices.SSH(S, x.get('ip') or g.c['manager'], g.c['nsx_user'], g.c['nsx_pw']); s.kind = 'mgr'
            else: s = g.fresh(k, x['ip'])
            ch = s.channel(); ch.get_pty('xterm-256color', cols, rows); ch.invoke_shell(); ch.settimeout(1); T['ch'] = ch
            lf.write(('# VitalOne terminal %s  %s  %s  %s\n' % (sid, who, x['name'], TERMK[k])).encode()); L.call_soon_threadsafe(put, {'ok': TERMK[k]})
            while not T['stop']:
                try: d = ch.recv(65536)
                except (TimeoutError, socket.timeout):
                    if time.time() - T['last'] > idle: L.call_soon_threadsafe(put, {'error': 'Closed after %d minutes without input' % (idle // 60)}); break
                    if time.time() - T['since'] > TERMMAX: L.call_soon_threadsafe(put, {'error': 'Closed after the 4-hour limit'}); break
                    continue
                if not d: break
                lf.write(d); L.call_soon_threadsafe(put, d)
        except Exception as e: L.call_soon_threadsafe(put, {'error': str(e) or type(e).__name__})
        finally:
            for z in (ch, s):
                try: z and z.close()
                except Exception: pass
            lf.close(); L.call_soon_threadsafe(put, None)
    L.run_in_executor(None, work); tok = r.cookies.get('nt', ''); line = ['']
    async def rd():
        async for m in ws:
            if m.type != WSMsgType.TEXT: continue
            try: j = json.loads(m.data)
            except ValueError: continue
            ch = T['ch']
            if 'r' in j and ch:
                try: ch.resize_pty(max(40, min(400, int(j['r'][0]))), max(10, min(200, int(j['r'][1]))))
                except Exception: pass
            d = str(j.get('d') or '')
            if not d or not ch: continue
            T['last'] = time.time(); await off(ch.send, d)
            if d.startswith('\x1b'): continue                  # 화살표 · 기능 키
            for z in d:
                if z in '\r\n':
                    if line[0].strip(): S.audit(who, 'term.cmd', device=x['name'], session=sid, cmd=line[0][:500])
                    line[0] = ''
                elif z in '\x7f\b': line[0] = line[0][:-1]
                elif z == '\x03': line[0] = ''
                elif z >= ' ': line[0] += z
        T['stop'] = True
    t = asyncio.create_task(rd())
    try:
        while not ws.closed and S.who(tok) and not T['stop']:
            try: m = await asyncio.wait_for(q.get(), 20)
            except asyncio.TimeoutError: continue
            if m is None: break
            await (ws.send_bytes(m) if isinstance(m, bytes) else ws.send_json(m))
    finally:
        T['stop'] = True; t.cancel(); TERMS.pop(sid, None)
        S.audit(who, 'term.close', device=x['name'], session=sid, minutes=round((time.time() - T['since']) / 60, 1))
        if not ws.closed: await ws.close()
    return ws


@need('admin')
async def term_logs(r):
    """세션 기록 파일 목록. 감사 로그 보관 기간이 지나면 지운다."""
    d = termdir(); lim = time.time() - sett()['audit_days'] * 86400; out = []
    for n in sorted(os.listdir(d), reverse=True):
        p_ = os.path.join(d, n); st = os.stat(p_)
        if st.st_mtime < lim: os.unlink(p_); continue
        out.append({'name': n, 'size': st.st_size, 't': st.st_mtime})
    return J({'logs': out[:500], 'on': sett()['term_on'], 'open': [{k: v for k, v in z.items() if k != 'ch'} for z in TERMS.values()]})


@need('admin')
async def term_log(r):
    n = r.match_info['name']
    if not re.match(r'^[\w.-]+\.log$', n): raise ValueError('Invalid name')
    p_ = os.path.join(termdir(), n)
    if not os.path.exists(p_): raise ValueError('Not found')
    S.audit(r['u']['name'], 'term.download', file=n)
    return web.FileResponse(p_, headers={'Content-Disposition': 'attachment; filename="%s"' % n.replace('.log', '.txt'), 'Content-Type': 'text/plain; charset=utf-8'})


@need('operator')
async def tail(r):
    """장비 로그를 흘려 본다. 파일은 정해진 것만 열 수 있고, 화면을 떠나면 장비의 tail도 끝난다."""
    x = target(r); p = next((p for k, _, p in LOGS.get(x['kind'], []) if k == r.query.get('log')), None)
    if not p: raise ValueError('This log is not available')
    ws = web.WebSocketResponse(heartbeat=20); await ws.prepare(r); S.audit(r['u']['name'], 'log.tail', target=x['name'], log=p); L = asyncio.get_running_loop(); st = {'stop': False}; q = asyncio.Queue(2000)
    def put(m):
        try: q.put_nowait(m)
        except asyncio.QueueFull: pass
    def work():
        ch = s = tag = None
        try:
            s = fab().fresh('edgeroot' if x['kind'] == 'edge' else 'host', x['ip']); ch = s.channel(); ch.get_pty('vt100', 4000, 50); ch.settimeout(1); kind = 'edgeroot' if x['kind'] == 'edge' else 'host'; tag = JOBS.begin(x['ip'], kind, 'Log stream ' + p, LOGMAX + 30, r['u']['name']); t0 = time.time()
            ch.exec_command(JOBS.wrap(kind, tag, ('timeout -t %d ' if kind == 'host' else 'timeout %d ') % LOGMAX + 'tail -n 200 -f ' + p)); buf = ''
            while not st['stop']:
                try: d = ch.recv(65536)
                except TimeoutError: continue
                if not d:
                    if time.time() - t0 >= LOGMAX - 5: L.call_soon_threadsafe(put, {'error': 'The log stream reached the %d-minute limit. Start it again to continue.' % (LOGMAX // 60)})
                    break
                buf += d.decode(errors='replace'); *ln, buf = buf.split('\n')
                if ln: L.call_soon_threadsafe(put, {'l': [z.rstrip('\r')[:2000] for z in ln]})
        except Exception as e: L.call_soon_threadsafe(put, {'error': str(e)})
        finally:
            try: ch and (ch.send('\x03'), ch.close())
            except Exception: pass
            if tag:
                try: JOBS.end(tag, s)
                except Exception: pass
            if s: s.close()
            L.call_soon_threadsafe(put, None)
    L.run_in_executor(None, work); tok = r.cookies.get('nt', '')
    async def rd():
        async for _ in ws: pass
        st['stop'] = True; put(None)
    t = asyncio.create_task(rd())
    try:
        while not ws.closed and S.who(tok):
            try: m = await asyncio.wait_for(q.get(), 20)
            except asyncio.TimeoutError: continue
            if m is None: break
            await ws.send_json(m)
    except (ConnectionError, RuntimeError): pass
    finally: st['stop'] = True; t.cancel(); await ws.close()
    return ws


@need('viewer')
async def logs(r): return J({k: [[a, b] for a, b, _ in v] for k, v in LOGS.items()})


# 상태 비교 — 작업 전후의 조회 결과를 저장해 달라진 것만 보여 준다
SKIP = {'perf', 'flow', 'err', 'ses', 'log', 'drop', 'fstat', 'pool', 'fs'}
SDIR = os.path.join(S.root, 'states'); os.makedirs(SDIR, exist_ok=True)


def spath(i):
    if not re.match(r'^[0-9a-f]{8}$', str(i)): raise ValueError('Recording not found')
    return os.path.join(SDIR, i + '.json')


@need('viewer')
async def st_list(r):
    o = []
    for n in os.listdir(SDIR):
        try: d = json.load(open(os.path.join(SDIR, n))); o.append(dict({k: d[k] for k in ('id', 'name', 't', 'who', 'n')}, devs=d.get('devs') or sorted({k.split(' › ')[0] for k in d['data']}), ids=d.get('ids') or []))
        except (ValueError, KeyError): pass
    return J(sorted(o, key=lambda z: -z['t']))


@need('operator')
async def st_new(r):
    b = await r.json(); f = await ready(); u = r['u']['name']
    if b.get('delete'): os.path.exists(spath(b['delete'])) and os.unlink(spath(b['delete'])); S.audit(u, 'state.delete', id=b['delete']); return J({'ok': 1})
    if len(os.listdir(SDIR)) >= 50: raise ValueError('Up to 50 states can be kept. Delete old ones')
    xs = [f.idx[i] for i in (b.get('ids') or []) if i in f.idx and f.idx[i]['kind'] in ('edge', 'host')][:40]
    if not xs: raise ValueError('Select an Edge or host')
    def one(x):
        o = {}
        for y in [x] + [c for c in x.get('children', []) if c['kind'] in ('sr', 'lb')]:
            for k, t, fn in inspect_.VIEWS.get(y['kind'], []):
                if not cmpstate.wanted(y['kind'], k) or y['kind'] == 'sr' and k == 'bgp' and y.get('rtype') != 'T0' or x['kind'] == 'host' and x.get('via') != 'ssh': continue
                try: d = fn(f.of(y), y)
                except Exception as e: d = {'cols': ['Error'], 'rows': [[str(e)]]}
                o['%s › %s%s' % (x['name'], '' if y is x else y['name'] + ' › ', t)] = {'kind': y['kind'], 'k': k, 'raw': d['raw'].splitlines()} if 'raw' in d else {'kind': y['kind'], 'k': k, 'cols': d['cols'], 'rows': [[c.get('v') if isinstance(c, dict) else c for c in w] for w in d['rows']]}
        return o
    def go():
        a = {}
        import concurrent.futures as cf
        with cf.ThreadPoolExecutor(4) as p:      # 한 번에 4대씩
            for o in p.map(one, xs): a.update(o)
        i = secrets.token_hex(4); d = {'id': i, 'name': str(b.get('name') or '')[:80] or time.strftime('%m-%d %H:%M'), 't': time.time(), 'who': u, 'n': len(a), 'devs': [x['name'] for x in xs], 'ids': [x['id'] for x in xs], 'data': a}
        with open(spath(i), 'w') as h: json.dump(d, h, ensure_ascii=False)
        return i
    i = await off(go); S.audit(u, 'state.save', name=b.get('name', ''), targets=[x['name'] for x in xs]); return J({'id': i})


@need('viewer')
async def st_get(r):
    d = await off(lambda: json.load(open(spath(r.match_info['id'])))); return J({'name': d['name'], 't': d['t'], 'devs': d.get('devs', []), 'items': [[k, (v[:300] if isinstance(v, list) else v['raw'][:300] if 'raw' in v else [' | '.join(map(str, v['cols']))] + [' | '.join(map(str, w)) for w in v['rows'][:300]])] for k, v in sorted(d['data'].items())]})


@need('viewer')
async def st_diff(r):
    def go():
        a, b = (json.load(open(spath(r.query[k]))) for k in ('a', 'b'))
        if a['t'] > b['t']: a, b = b, a
        return dict(cmpstate.diff(a['data'], b['data'], a['t'], b['t']), a={k: a[k] for k in ('name', 't')}, b={k: b[k] for k in ('name', 't')})
    try: return J(await off(go))
    except FileNotFoundError: raise ValueError('Recording not found')


@need('viewer')
async def policy(r):
    """세그먼트, 게이트웨이, 가상 서버, Pool, NAT 목록 — NSX 구성 기준"""
    f, k = await ready(), r.match_info['k']
    def go():
        t = f.topo(); n = lambda p: t.names.get(p, (p or '').split('/')[-1]); on = lambda x: 'On' if x.get('enabled', True) else 'Off'
        if k == 'seg': return [[s.get('display_name'), ', '.join(u.get('gateway_address', '') for u in s.get('subnets') or []), n(s.get('connectivity_path')) if s.get('connectivity_path') else '', 'VLAN ' + ','.join(s['vlan_ids']) if s.get('vlan_ids') else 'Overlay', s.get('overlay_id', ''), cnt.get(s['path'], 0)] for cnt in [{}] for _ in [[cnt.__setitem__(p['parent_path'], cnt.get(p['parent_path'], 0) + 1) for p in t.ports if p.get('parent_path')]] for s in t.seg]
        if k == 'gw':
            c, l = {}, {}
            for s in t.seg: c[s.get('connectivity_path')] = c.get(s.get('connectivity_path'), 0) + 1
            for s in t.lbs: l[s.get('connectivity_path')] = l.get(s.get('connectivity_path'), 0) + 1
            return [[x.get('display_name'), y, n(x.get('tier0_path')) if x.get('tier0_path') else '', x.get('ha_mode') or x.get('failover_mode', ''), c.get(x['path'], 0), l.get(x['path'], 0)] for y, L in (('T0', t.t0), ('T1', t.t1)) for x in L]
        if k == 'vs': return [[v.get('display_name'), v.get('ip_address'), ','.join(v.get('ports', [])), on(v), n2(t.lbp, v.get('lb_service_path')), n2(t.poolp, v.get('pool_path')), n((t.lbp.get(v.get('lb_service_path')) or {}).get('connectivity_path')) if t.lbp.get(v.get('lb_service_path')) else ''] for v in t.vs]
        if k == 'pool': return [[p.get('display_name'), len(p.get('members', [])), ', '.join('%s:%s' % (m.get('ip_address'), m.get('port', '')) for m in p.get('members', [])[:20]), p.get('algorithm', ''), ', '.join(u.get(p['path'], []))] for u in [{}] for _ in [[u.setdefault(v.get('pool_path'), []).append(v.get('display_name', '')) for v in t.vs]] for p in t.pool]
        if k == 'nat': return [[x.get('display_name'), x.get('action'), x.get('source_network') or '', x.get('destination_network') or '', x.get('translated_network') or '', n('/'.join(x['path'].split('/')[:4])), on(x)] for x in t.nat]
        raise ValueError('Unknown list')
    def n2(d, p): return (d.get(p) or {}).get('display_name', '')
    return J(await off(go))


@need('viewer')
async def conn(r): return J(dict(STAT, open=FAB.opened() if FAB else 0, live=len(LIVE) + len(core_live()), cap=len(C.run), col=len(COL.run), alert=len(ALR.active()), sync=SY['run'], rec=len(REC.on), full=REC.full, t=(FAB.tree_ or {}).get('t') if FAB else None))


def prune_all():
    st = sett(); n = {'captures': C.prune(), 'collections': COL.prune(), 'recordings': REC.prune(st['rec_days'])}
    t = time.time() - 86400 * st['audit_days']; n['audit'] = S.q('select count(*) n from audit where t<?', t)[0]['n']; n['audit'] and S.q('delete from audit where t<?', t)
    if any(n.values()): S.audit('system', 'data.prune', **n)
    return n


def dsize(p): return sum(os.path.getsize(os.path.join(a, f)) for a, _, fs in os.walk(p) for f in fs if os.path.exists(os.path.join(a, f)))


@need('admin')
async def data_get(r):
    def go():
        st = sett(); u = shutil.disk_usage(S.root); q = lambda s: S.q(s)[0]
        o = q('select count(*) n, min(t) o from coll')
        c, e, a = q('select count(*) n, min(t) o from cap'), q('select count(*) n, min(t0) o, coalesce(sum(bytes),0) b from rec'), q('select count(*) n, min(t) o from audit')
        sf = [os.path.join(SDIR, x) for x in os.listdir(SDIR) if x.endswith('.json')]
        return {'free': u.free, 'total': u.total, 'rows': [
            {'k': 'cap', 'n': c['n'], 'bytes': dsize(C.dir), 'old': c['o'], 'days': st['keep_days'], 'max': st['keep'], 'cap': 8 << 30},
            {'k': 'rec', 'n': e['n'], 'bytes': e['b'], 'old': e['o'], 'days': st['rec_days'], 'cap': REC.quota()},
            {'k': 'state', 'n': len(sf), 'bytes': sum(map(os.path.getsize, sf)), 'old': min(map(os.path.getmtime, sf)) if sf else None, 'max': 50},
            {'k': 'coll', 'n': o['n'], 'bytes': dsize(COL.dir), 'old': o['o'], 'each': 1},
            {'k': 'audit', 'n': a['n'], 'bytes': None, 'old': a['o'], 'days': st['audit_days']}]}
    return J(await off(go))


@need('admin')
async def data_post(r):
    b = await r.json(); k = b.get('kind'); d = max(0, int(b.get('days') or 0)); t = time.time() - 86400 * d; u = r['u']['name']
    def go():
        if k == 'cap': return C.delete([x['id'] for x in S.q('select id from cap where t<?', t)], u)
        if k == 'rec': i = [x['id'] for x in S.q('select id from rec where t1<?', t)]; REC.delete(i); REC.full = REC.used() > REC.quota(); return len(i)
        if k == 'state':
            n = 0
            for x in os.listdir(SDIR):
                p = os.path.join(SDIR, x)
                if x.endswith('.json') and os.path.getmtime(p) < t: os.unlink(p); n += 1
            return n
        if k == 'coll': i = [x['id'] for x in S.q("select id from coll where t<? and state!='running'", t)]; COL.delete(i); return len(i)
        if k == 'audit':
            if d < 30: raise ValueError('Audit log entries from the last 30 days cannot be deleted')
            n = S.q('select count(*) n from audit where t<?', t)[0]['n']; S.q('delete from audit where t<?', t); return n
        raise ValueError('Unknown data type')
    n = await off(go); S.audit(u, 'data.delete', kind=k, older_than_days=d, count=n); return J({'deleted': n})


async def reaper(app):
    n = 0
    while True:
        await asyncio.sleep(5); n += 1
        try:
            if n % 60 == 1: await off(prune_all)      # 5분마다 보관 기한이 지난 데이터를 지운다
            await off(REC.sweep)
            if FAB and not SY['run']: await off(FAB.reap, sett()['idle_s'])
        except Exception: pass


CFILE = os.path.join(S.root, 'cache.json')


def cached(k, v=None):
    """자동 완성과 예시는 마지막 결과를 쓴다. 화면을 여는 것만으로 NSX를 조회하지 않는다."""
    try: d = json.load(open(CFILE))
    except (OSError, ValueError): d = {}
    if d.get('m') != (FAB.c['manager'] if FAB else ''): d = {'m': FAB.c['manager'] if FAB else ''}
    if v is None: return d.get(k)
    d[k] = v; open(CFILE + '.tmp', 'w').write(json.dumps(d, ensure_ascii=False)); os.replace(CFILE + '.tmp', CFILE); return v


@need('viewer')
async def loadhost(r):
    x = target(r)
    if x.get('lazy'): await off(fab().load_host, x)
    return J(x)


CMD = re.compile(r'^(get|get [A-Za-z0-9 ._:/|,-]{1,180})$')


@need('operator')
async def edgecli(r):
    """Edge NSX CLI 조회 명령. get으로 시작하는 한 줄만 허용한다."""
    b = await r.json(); x = (await ready()).idx.get(b.get('id')); c = ' '.join(str(b.get('cmd', '')).split(' ')).strip()
    if not x or x['kind'] != 'edge': raise ValueError('Select an Edge')
    if not CMD.match(c): raise ValueError('Only read-only commands that start with get are allowed')
    S.audit(r['u']['name'], 'edge.cli', edge=x['name'], cmd=c); t = time.time(); o = await off(lambda: fab().cli(x['ip'], c, timeout=60)); return J({'out': o[-2000000:], 'cost': round(time.time() - t, 2), 'via': 'central' if fab().via.get(x['ip']) else 'direct'})


@need('viewer')
async def watch_post(r):
    """고른 객체의 현재 값만 읽는다. 전체를 읽는 경로는 없다."""
    b = await r.json(); return J(await off((await ready()).watch_read, watch, [str(i) for i in b.get('ids') or []]))


@need('viewer')
async def logical(r): return J(await off((await ready()).logical, watch))


FOCUS_SETS, FOCUS_MAX = 20, watch.MAX


@need('viewer')
async def focus_get(r): return J(dict(S.get('focus:' + r['u']['name']) or {'sets': [{'name': 'Default', 'o': []}], 'cur': 0}, max=FOCUS_MAX))


@need('viewer')
async def focus_put(r):
    b = await r.json(); L = b.get('sets') or []
    if not 1 <= len(L) <= FOCUS_SETS: raise ValueError('Up to %d focus lists can be kept' % FOCUS_SETS)
    o = []
    for s in L:
        x = {z['id']: {'id': str(z['id'])[:300], 'n': str(z.get('n', ''))[:200], 'k': str(z.get('k', ''))[:12]} for z in s.get('o', [])}
        if len(x) > FOCUS_MAX: raise ValueError('A focus list can hold up to %d objects' % FOCUS_MAX)
        o.append({'name': str(s.get('name') or 'Default')[:60], 'o': list(x.values())})
    d = {'sets': o, 'cur': min(max(0, int(b.get('cur') or 0)), len(o) - 1)}; S.put('focus:' + r['u']['name'], d); return J({'ok': 1})


LASTR = {}      # 사용자별 마지막 점검, 진단 결과(저장을 누르면 기록으로 남긴다)
LASTF = lambda: os.path.join(S.root, 'last.json')
LAST = {}


def lastload():
    if LAST: return
    try: LAST.update(json.load(open(LASTF())))
    except (OSError, ValueError): pass


def keep(k, v):
    """마지막 결과 — 대시보드가 장비에 접속하지 않고 바로 보여 준다."""
    lastload(); LAST.update({k: v, k + '_t': time.time(), 'mgr': fab().c['manager']})
    with open(LASTF() + '.tmp', 'w') as h: json.dump(LAST, h, ensure_ascii=False)
    os.replace(LASTF() + '.tmp', LASTF())


@need('viewer')
async def last(r):
    lastload(); return J(LAST if LAST.get('mgr') == fab().c['manager'] else {})


@need('viewer')
async def edgeload(r):
    b = await r.json(); d = await off((await ready()).edgeload, [str(i) for i in b.get('ids') or []]); o = {z['id']: z for z in (LAST.get('edges') or {}).get('rows', []) if z['id'] in fab().idx}; o.update({z['id']: z for z in d['rows']}); keep('edges', {'t': d['t'], 'rows': list(o.values())}); return J(d)


@need('admin')
async def probe(r):
    """장비마다 실제로 로그인해 어떤 방법으로 값을 읽는지 확인한다."""
    f = await ready()
    want = [i for i in r.query.get('ids', '').split(',') if i][:50]
    def one(x):
        o = {'id': x['id'], 'name': x['name'], 'ip': x['ip'], 'kind': x['kind'], 'via': x.get('via', ''), 'why': x.get('why') or x.get('nossh') or x.get('error') or '', 'nonsx': bool(x.get('nonsx')), 'cluster': x.get('cluster', '')}
        try:
            if x['kind'] == 'edge':
                try: f.ssh('edgeroot', x['ip']).transport(); o['root'] = 'ok'
                except Exception as e: o['root'] = str(e)
            elif x.get('via') == 'ssh': f.ssh('host', x['ip']).run('true')
        except Exception as e: o['why'] = str(e)
        return o
    return J(await off(lambda: list(f.pool.map(one, [f.idx[i] for i in want if i in f.idx and f.idx[i]['kind'] in ('edge', 'host')]))))


@need('admin')
async def users(r):
    if r.method == 'POST':
        b = await r.json(); n, w, me_ = b.get('name', '').strip(), b.get('do'), r['u']['name']
        have = any(x['name'] == n for x in S.users())
        if w == 'add':
            if have: raise ValueError('The account already exists')
            if not n or len(n) > 40 or not all(ch.isalnum() or ch in '.-_@' for ch in n): raise ValueError('Usernames can contain letters, numbers and . - _ @ only')
            await off(S.set_user, n, b['pw'], b['role'], 1)
        elif w == 'reset':
            u = next((x for x in S.users() if x['name'] == n), None)
            if not u: raise ValueError('Account not found')
            if n == me_: raise ValueError('Change your own password from your account menu')
            await off(S.set_user, n, b['pw'], u['role'], 1)
        elif w in ('role', 'off', 'delete'):
            if n == me_: raise ValueError('You cannot change the role of, disable or delete your own account')
            S.edit_user(n, **({'role': b['role']} if w == 'role' else {'off': bool(b['off'])} if w == 'off' else {'delete': True}))
        else: raise ValueError('Invalid request')
        S.audit(me_, 'user.' + w, name=n, role=b.get('role', ''), off=b.get('off', ''))
    return J(S.users())


@need('admin')
async def audit(r): return J(S.q('select * from audit order by t desc limit 20000'))    # 보관 기간 안의 전체(설정의 감사 로그 보관 기간). 화면이 쪽으로 나눈다


async def index(r): return web.FileResponse(os.path.join(STATIC, 'index.html'))


def make_cert():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as se
    from cryptography.hazmat.primitives.asymmetric import ec
    k, c = os.path.join(S.root, 'tls.key'), os.path.join(S.root, 'tls.crt')
    try:                                                     # 옛 제품 이름으로 만든 자체 서명 인증서는 새 이름으로 다시 만든다(고객이 넣은 인증서는 그대로)
        o = x509.load_pem_x509_certificate(open(c, 'rb').read())
        if o.subject == o.issuer and o.subject.rfc4514_string() == 'CN=nsx-troubleshooter':
            for z in (c, k): os.replace(z, z + '.old')
    except (OSError, ValueError): pass
    if not os.path.exists(c):
        key = ec.generate_private_key(ec.SECP256R1()); n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'VitalOne ' + socket.gethostname())]); now = datetime.datetime.now(datetime.timezone.utc)
        crt = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=820)).add_extension(x509.SubjectAlternativeName([x509.DNSName('nsx-troubleshooter')]), False).sign(key, hashes.SHA256())
        fd = os.open(k, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, key.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption())); os.close(fd)
        open(c, 'wb').write(crt.public_bytes(se.Encoding.PEM))
    x = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); x.load_cert_chain(c, k); return x


async def up(app):
    app['tlock'], app['hlock'] = asyncio.Lock(), asyncio.Lock(); load()
    app['rp'] = asyncio.create_task(reaper(app))
    if FAB and S.q('select 1 from span limit 1'): app['cl'] = asyncio.create_task(off_bg(C.cleanup_stale))
    if FAB and S.q('select 1 from job limit 1'): app['jb'] = asyncio.create_task(off_bg(JOBS.sweep))      # 앱이 죽기 전에 띄운 작업이 장비에 남았는지 확인
    if FAB and COL.resume: app['cr'] = asyncio.create_task(off_bg(COL.resume_pending))      # 재시작 전에 돌던 수집을 이어 간다


async def off_bg(f): return await off(f)


COL = collect.Collect(S, lambda: FAB, label)


def notify_conf():
    c = json.loads(json.dumps(S.get('notify') or {})); m = c.get('smtp') or {}
    if m.get('pwe'):
        try: m['password'] = S.f.decrypt(m['pwe'].encode()).decode()
        except Exception: m['password'] = ''
    w = c.get('webhook') or {}
    for z in ('token', 'secret'):
        try: w[z] = S.f.decrypt(w[z + 'e'].encode()).decode() if w.get(z + 'e') else ''
        except Exception: w[z] = ''
    return c


ALR = alerts.Alerts(S, notify_conf); COL.on_value = ALR.feed


@need('viewer')
async def col_list(r): return J({'rows': await off(COL.list), 'max': {'obj': collect.MAXOBJ, 'dur': collect.MAXDUR, 'iv': collect.MINIV, 'runs': collect.RUNS}})


@need('viewer')
async def calls(r):
    import devices
    n = int(r.query.get('n', 0)); L = [dict(c) for c in list(devices.CALLS) if c['n'] > n or (c.get('v') or 0) > n or c['ms'] is None]; nm = {x['ip']: x['name'] for k in ('edges', 'hosts') for x in (FAB.tree_ or {}).get(k, [])} if FAB else {}
    for c in L: c['name'] = nm.get(c['dev'], c['dev'])
    return J({'n': devices.CSEQ[0], 't': time.time(), 'calls': L[-200:]})


@need('operator')
async def col_post(r):
    b = await r.json(); u = r['u']['name']; await ready()
    if b.get('stop'): COL.doc(b['stop']); COL.stop(b['stop']); S.audit(u, 'collect.stop', id=b['stop']); return J({'ok': 1})
    if b.get('delete'): n = await off(COL.delete, [str(i) for i in b['delete']][:200]); S.audit(u, 'collect.delete', n=n); return J({'deleted': n})
    i = await off(COL.start, u, b); d = COL.doc(i); S.audit(u, 'collect.start', id=i, targets=[o['name'] for o in d['objs']], items=d['items'], minutes=d['dur'] // 60, interval=d['iv']); return J({'id': i})


@need('viewer')
async def col_get(r):
    i, q = r.match_info['id'], r.query
    if q.get('obj'): return J(await off(COL.series, i, q['obj']))
    if q.get('log'): return J({'text': await off(COL.log, i, q['log'])})
    if q.get('zip') or q.get('f'):
        fm = 'csv' if q.get('f') == 'csv' else 'xlsx'; d_ = COL.doc(i)
        return dl(await off(COL.export, i, fm), fname('VitalOne-collection', d_.get('name'), time.strftime('%Y-%m-%d_%H%M', time.localtime(d_['t']))), 'xlsx' if fm == 'xlsx' else 'zip')
    return J(await off(COL.result, i))


async def halt_all(quiet=False):
    """장비에서 도는 것을 모두 멈춘다: 실시간 화면, 캡처, esxtop, 열린 연결."""
    n = {'live': len(LIVE), 'captures': len(C.run)}
    if not quiet: REC.stop(list(REC.on.keys()))      # 꺼질 때(quiet)는 녹화를 남겨 두고, 화면은 다시 켜지면 스스로 다시 연결한다
    for L in list(LIVE.values()):
        for w in list(L):
            try:
                if not quiet: await w.send_json({'t': time.time(), 'stopped': 'Stopped in Running Tasks (Stop all)'})
                await w.close()
            except Exception: pass
    for z in TERMS.values(): z['stop'] = True
    LIVE.clear()                                     # 읽기 고리가 바로 끝나고 실행 중인 작업에서도 바로 빠진다
    if not quiet:
        for k in list(core_live()): CORESTOP[k] = time.time(); n['live'] += 1
        CORE.clear()
    for d in C.run.values(): d['stop'] = True
    COL.stop(skip=1)
    if FAB and getattr(FAB, 'hstop', None): FAB.hstop.set()
    if FAB and SY['run']: FAB.sstop.set()
    if FAB:
        for t in FAB.tops.values(): t.stop = True
    for _ in range(60):
        if not C.run and not COL.run: break
        await asyncio.sleep(.5)
    await asyncio.sleep(1.5)
    return n


def tf_sweep():
    """우리가 만든 Traceflow 객체가 남아 있으면 지운다."""
    n = 0
    try:
        for g in FAB.fabs:
            for t in g.nsx.get('/policy/api/v1/infra/traceflows').get('results', []):
                if str(t.get('id', '')).startswith('nsx-ts-'): g.nsx.req('DELETE', '/policy/api/v1/infra/traceflows/' + t['id']); n += 1
    except Exception: return None
    return n


def act_state():
    f = FAB; nm = {x['ip']: x['name'] for x in f.idx.values() if x.get('kind') in ('edge', 'host') and x.get('ip')} if f else {}; now = time.time(); KN = {'edge': 'Edge CLI', 'edge2': 'Edge CLI', 'edgeroot': 'Edge root', 'host': 'ESX root'}
    FS = getattr(f, 'fabs', [f]) if f else []                 # NSX를 여러 대 등록하면 NSX마다 연결이 따로 있다
    def nm_(i): x = f.idx.get(i[4:] if i.startswith('top:') else i) if f else None; return (label(x) if x and x.get('kind') in ('lif', 'vnic') else (x or {}).get('name')) or i
    def dip(i):                                                # 실시간 읽기 대상이 쓰는 장비 IP
        x = f.idx.get(i[4:] if i.startswith('top:') else i) if f else None
        if not x: return None
        if x.get('kind') in ('edge', 'host'): return x.get('ip')
        h = x.get('host'); return x.get('edge') or x.get('edge_ip') or x.get('host_ip') or ((f.idx.get(h) or {}).get('ip') if isinstance(h, str) else None)
    keep = {}                                                  # 장비 IP -> 그 연결을 쓰는 실행 중 작업
    for i in LIVE: ip = dip(i); ip and keep.setdefault(ip, []).append(['esxtop' if i.startswith('top:') else 'Live values', nm_(i)])
    for (e, u) in core_live(): ip = dip(e); ip and keep.setdefault(ip, []).append(['Edge Cores', nm_(e)])
    for d in list(COL.run.values()):
        for o in d['objs']: ip = dip(o.get('id', '')); ip and keep.setdefault(ip, []).append(['Timed collection', o['name']])
    idle_s = sett()['idle_s']
    def row(dev, ip, kind, s, busy):
        idle = round(now - s.last); u = keep.get(ip, [])
        return {'dev': dev, 'ip': ip, 'kind': kind, 'idle': idle, 'busy': busy, 'by': u, 'left': None if busy or u else max(0, idle_s - idle)}
    conns = []
    for g in FS:
        conns += [row(nm.get(ip, ip), ip, KN.get(k, k), s, s.busy) for (k, ip), s in list(g.conns.items()) if s.t and s.t.is_active()]
        if g.central and g.central.t and g.central.t.is_active(): conns.append(row('NSX Manager', g.central.host, 'Central CLI', g.central, g.central.busy))
    if f: conns += [row(v.c.get('name') or v.c['addr'], v.c['addr'], 'vCenter API', v, v.busy) for v in f.vcs.values() if v.s]
    live = [{'id': 'live:' + i, 'name': nm_(i), 'kind': 'esxtop' if i.startswith('top:') else 'Live values', 'viewers': len(w), 'who': WHO.get(i, ''), 'since': SINCE.get(i), 'rec': (('top', i[4:]) if i.startswith('top:') else ('live', i)) in REC.on} for i, w in LIVE.items()]
    live += [{'id': 'core:%s|%s' % (e, u), 'name': nm_(e), 'kind': 'Edge Cores', 'viewers': 1, 'who': u, 'since': v['since'], 'rec': ('core', e) in REC.on} for (e, u), v in core_live().items()]
    live += [{'id': 'col:' + d['id'], 'name': ', '.join(o['name'] for o in d['objs']), 'kind': 'Timed collection', 'viewers': 0, 'who': d['who'], 'since': d['t'], 'rec': True} for d in list(COL.run.values())]
    live += [{'id': 'term:' + z['id'], 'name': z['dev'], 'kind': 'Terminal (%s)' % z['login'], 'viewers': 1, 'who': z['who'], 'since': z['since'], 'rec': False} for z in list(TERMS.values())]
    caps = [{'id': d['id'], 'who': d['who'], 'points': len(d['points']), 'left': max(0, round(d['t'] + d['secs'] - now)), 'since': d['t']} for d in C.run.values()]
    jobs = [dict(j, name=nm.get(j['dev'], j['dev'])) for j in JOBS.rows()]
    spans = [{'dev': nm.get(x['edge'], x['edge']), 'sid': x['sid']} for x in S.q('select * from span')]
    return {'conns': conns, 'live': live, 'caps': caps, 'jobs': jobs, 'spans': spans, 'sync': SY['run'], 'idle_s': idle_s, 'live_min': sett()['live_min']}


@need('viewer')
async def act_get(r): return J(act_state())


@need('operator')
async def act_post(r):
    b = await r.json(); f = fab(); rep = {}
    if b.get('action') == 'stop': rep['stopped'] = await halt_all()
    elif b.get('action') == 'stop_sel':                       # 고른 것만 멈춘다: 실시간 읽기(녹화 포함) · 기간 수집 · 캡처
        n = 0
        for k in [str(z) for z in (b.get('ids') or [])][:200]:
            if k.startswith('live:'):
                i = k[5:]; await off(REC.stop, [('top', i[4:]) if i.startswith('top:') else ('live', i)])
                for w in list(LIVE.get(i, ())):
                    try: await w.send_json({'t': time.time(), 'stopped': 'Stopped in Running Tasks by %s' % r['u']['name']}); await w.close()
                    except Exception: pass
                LIVE.pop(i, None); WAKE.get(i) and WAKE[i].set(); n += 1
            elif k.startswith('core:'):
                e, _, u = k[5:].partition('|'); CORESTOP[(e, u)] = time.time(); CORE.pop((e, u), None); await off(REC.stop, [('core', e)]); n += 1
            elif k.startswith('col:'): COL.stop(k[4:]); n += 1
            elif k.startswith('term:') and k[5:] in TERMS: TERMS[k[5:]]['stop'] = True; n += 1
            elif k.startswith('cap:') and k[4:] in C.run: C.run[k[4:]]['stop'] = True; n += 1
        S.audit(r['u']['name'], 'activity.stop', n=n); return J({'stopped': n, 'state': act_state()})
    elif b.get('action') == 'close_idle':                     # 지금 아무 작업도 쓰지 않는 연결을 자동 종료 시간을 기다리지 않고 닫는다
        busy_ip = {c['ip'] for c in act_state()['conns'] if c['by']}
        def shut():
            n = 0
            for g in getattr(f, 'fabs', [f]):
                for (k, ip), c in list(g.conns.items()) + ([(('central', g.central.host), g.central)] if g.central else []):
                    if c.t and c.t.is_active() and not c.busy and ip not in busy_ip: c.close(); n += 1
            for v in f.vcs.values():
                if v.s and not v.busy: v.close(); n += 1
            return n
        n = await off(shut); S.audit(r['u']['name'], 'activity.close_idle', n=n); return J({'closed': n, 'state': act_state()})
    elif b.get('action') != 'verify': raise ValueError('Unknown action')
    def chk():
        out = JOBS.sweep(); devs = []
        for (k, ip), s in [z for g in getattr(f, 'fabs', [f]) for z in list(g.conns.items())]:   # 지금 root로 닿는 장비는 표식 프로세스가 없는지 직접 본다(NSX마다)
            if k in ('host', 'edgeroot') and s.t and s.t.is_active() and not JOBS.live:
                try: devs.append(JOBS.verify(ip, k))
                except Exception as e: devs.append({'dev': ip, 'error': str(e)})
        sp = C.cleanup_stale(); return out, devs, len(sp)
    rep['jobs'], rep['devices'], rep['spans'] = await off(chk); rep['traceflows'] = await off(tf_sweep)
    if b.get('action') == 'stop': n0 = f.opened(); await off(f.reap, -1, True); rep['closed'] = max(0, n0 - f.opened())
    S.audit(r['u']['name'], 'activity.' + b['action'], **{k: (len(v) if isinstance(v, list) else v) for k, v in rep.items()}); rep['state'] = act_state(); return J(rep)


async def down(app):
    await off(COL.suspend_all)
    try: await asyncio.wait_for(halt_all(quiet=True), 40)
    except Exception: pass
    await off(REC.sweep, True)
    if FAB:
        try: await off(FAB.close)
        except Exception: pass


def app():
    a = web.Application(middlewares=[guard], client_max_size=1 << 17); a.on_startup.append(up); a.on_shutdown.append(down); g, p = a.router.add_get, a.router.add_post
    g('/', index); a.router.add_static('/static', STATIC); p('/api/login', login); p('/api/logout', logout); g('/api/me', me); g('/api/tree', tree)
    g('/api/sessions/{id}', sessions); g('/api/live/{id}', live); p('/api/cap', cap_start); g('/api/cap', cap_list); p('/api/cap/delete', cap_delete); g('/api/cap/{cid}', cap_get); p('/api/cap/{cid}/stop', cap_stop)
    g('/api/cap/{cid}/compare', cap_compare); g('/api/cap/{cid}/zip', cap_zip); g('/api/cap/{cid}/{n:\\d+}/packets', cap_packets); g('/api/cap/{cid}/{n:\\d+}.pcap', cap_file)
    g('/api/views/{id}', views); g('/api/view/{id}/{v}', view); g('/api/health', health); g('/api/health/progress', health_prog); p('/api/health', health_cancel); g('/api/find', find); g('/api/diagnose', diagnose); p('/api/tep', tep); p('/api/trace', trace); g('/api/calls', calls); g('/api/collect', col_list); p('/api/collect', col_post); g('/api/collect/{id}', col_get)
    g('/api/cap/{cid}/{n:\\d+}/tcp', cap_tcp); g('/api/hostkeys', hostkeys); p('/api/hostkeys', hostkeys); p('/api/password', password)
    g('/api/data', data_get); p('/api/data', data_post); g('/api/conf', conf_get); p('/api/conf', conf_put); p('/api/unlock', unlock); g('/api/devlogin', devlogin); p('/api/devlogin', devlogin); p('/api/edgecli', edgecli); g('/api/hostload/{id}', loadhost); g('/api/ips', iplist); g('/api/sync', sync_get); g('/api/activity', act_get); p('/api/activity', act_post); p('/api/sync', sync_post); g('/api/met', met_objs); g('/api/met/get', met_get); g('/api/met/export', met_export); g('/api/rec/zip', rec_zip); g('/api/alerts', alerts_get); p('/api/alerts', alerts_post); g('/api/notify', notify_get); p('/api/notify', notify_post); p('/api/xlsx', xlsx_post); g('/api/rec/on', rec_on); g('/api/rec/space', rec_space); g('/api/rec', rec_list); p('/api/rec', rec_post); g('/api/rec/{id}', rec_get); g('/api/rec/{id}/at', rec_at); g('/api/rec/{id}/csv', rec_csv); g('/api/conn', conn); g('/api/policy/{k}', policy); g('/api/changes', changes); p('/api/changes/stop', changes_stop); g('/api/changes/progress', changes_prog); g('/api/tail/{id}', tail); g('/api/logs', logs); g('/api/state', st_list); p('/api/state', st_new); g('/api/state/diff', st_diff); g('/api/state/{id:[0-9a-f]{8}}', st_get); g('/api/examples', examples); g('/api/pk/{cid}/{n:\\d+|all}/{w}', pk); p('/api/pkup', pk_up); g('/api/settings', set_get); p('/api/settings', set_put); g('/api/banner', banner); g('/api/tls', tls); p('/api/tls', tls); g('/api/about', about); g('/api/bundle', bundle); p('/api/need', capneed); g('/api/cores/{id}', edgecores); p('/api/watch', watch_post); g('/api/logical', logical); g('/api/focus', focus_get); p('/api/focus', focus_put); g('/api/probe', probe); g('/api/last', last); p('/api/edgeload', edgeload); g('/api/dcmd/cat', dcmd_cat); g('/api/dcmd/args/{id}', dcmd_args); p('/api/dcmd', dcmd); p('/api/numarate', numarate); g('/api/term/{id}', term); g('/api/termlogs', term_logs); g('/api/termlog/{name}', term_log); p('/api/vcenter', vc_put); p('/api/nsxinst', nsx_put); p('/api/validate', validate); g('/api/users', users); p('/api/users', users); g('/api/audit', audit); return a


if __name__ == '__main__':
    import logging; logging.getLogger('paramiko').setLevel(logging.CRITICAL)
    if sys.argv[1:2] == ['adduser']:          # 암호는 명령행이 아니라 표준 입력으로 받는다
        S.set_user(sys.argv[2], sys.stdin.readline().rstrip('\n'), sys.argv[3]); print('ok'); sys.exit()
    web.run_app(app(), host=os.environ.get('NT_HOST', '0.0.0.0'), port=int(os.environ.get('NT_PORT', 8443)), ssl_context=make_cert(), access_log=None)
