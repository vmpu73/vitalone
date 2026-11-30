import asyncio, datetime, io, ipaddress, json, os, ssl, subprocess, sys, time, zipfile
from aiohttp import web, WSMsgType
sys.path.insert(0, os.path.dirname(__file__))
from store import Store, ROLES
from devices import Fabric
from capture import Captures
import diag, inspect_

ROOT = os.environ.get('NT_DATA', os.path.join(os.path.dirname(__file__), '..', 'data'))
STATIC = os.path.join(os.path.dirname(__file__), '..', 'static')
try: VER = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'VERSION')).read().strip()
except OSError: VER = '?'
S = Store(os.path.abspath(ROOT)); FAB = None
C = Captures(S, lambda: FAB)
KEYS = ('manager', 'nsx_user', 'nsx_pw', 'verify', 'edge_user', 'edge_pw', 'edge_root_pw', 'host_pw', 'overrides')
SECRET = ('nsx_pw', 'edge_pw', 'edge_root_pw', 'host_pw', 'overrides')


def load():
    global FAB
    old, c = FAB, S.get('target'); FAB = Fabric(S, c) if c else None
    if old: old.close()


def off(f, *a): return asyncio.get_running_loop().run_in_executor(None, f, *a)
def J(x, status=200): return web.json_response(x, status=status, dumps=lambda o: json.dumps(o, ensure_ascii=False))


def need(role):
    def deco(f):
        async def w(r):
            u = S.who(r.cookies.get('nt', ''))
            if not u: return J({'error': '로그인이 필요합니다'}, 401)
            if ROLES[u['role']] < ROLES[role]: return J({'error': '권한이 없습니다'}, 403)
            r['u'] = u; return await f(r)
        return w
    return deco


@web.middleware
async def guard(request, handler):
    r, h = request, handler
    o = r.headers.get('Origin')
    if (r.method not in ('GET', 'HEAD') or r.headers.get('Upgrade')) and (not o or o.split('://')[-1] != r.host):
        return J({'error': '허용되지 않은 요청'}, 403)
    try: resp = await h(r)
    except web.HTTPException: raise
    except PermissionError as e: resp = J({'error': str(e)}, 401)
    except (ValueError, KeyError, TypeError) as e: resp = J({'error': str(e) or '잘못된 요청'}, 400)
    except Exception as e: resp = J({'error': str(e) or type(e).__name__}, 502)
    if not resp.prepared:
        resp.headers.update({'X-Frame-Options': 'DENY', 'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'"})
    return resp


async def login(r):
    b = await r.json(); t = await off(S.login, b['name'], b['pw'], r.remote); S.audit(b['name'], 'login', ip=r.remote)
    x = J({'ok': 1}); x.set_cookie('nt', t, httponly=True, secure=True, samesite='Strict', max_age=8 * 3600); return x


async def logout(r):
    S.sessions.pop(r.cookies.get('nt', ''), None); return J({'ok': 1})


@need('viewer')
async def me(r): return J({'name': r['u']['name'], 'role': r['u']['role'], 'ready': bool(FAB), 'version': VER})


def fab():
    if not FAB: raise ValueError('먼저 설정에서 NSX를 등록하십시오')
    return FAB


@need('viewer')
async def tree(r):
    f = fab()
    if not f.tree_ or (r.query.get('refresh') and time.time() - f.tree_['t'] > 5):
        async with r.app['tlock']:
            await off(f.build)
    return J(f.tree_)


def target(r):
    x = fab().idx.get(r.match_info['id'])
    if not x: raise ValueError('없는 대상입니다. 대상 목록을 새로 고치십시오')
    return x


@need('viewer')
async def sessions(r):
    x = target(r); rows = await off(fab().sessions, x); q = r.query.get('q', '').lower().split()
    hit = [s for s in rows if all(w in ' '.join(str(v) for v in s.values()).lower() for w in q)]
    def top(k):
        n = {}
        for s in hit: ip = s[k].rsplit(':', 1)[0]; n[ip] = n.get(ip, 0) + 1
        return sorted(n.items(), key=lambda z: -z[1])[:10]
    return J({'total': len(rows), 'match': len(hit), 'rows': hit[:1000], 'top_src': top('src'), 'top_dst': top('dst')})


@need('viewer')
async def views(r): x = target(r); return J([[k, t] for k, t, _ in inspect_.VIEWS.get(x['kind'], [])])


@need('viewer')
async def view(r): return J(await off(inspect_.view, fab(), target(r), r.match_info['v']))


async def ready():
    f = fab()
    if not f.tree_: raise ValueError('대상 목록을 먼저 읽어야 합니다')
    return f


@need('viewer')
async def health(r):
    async with r.app['hlock']: return J(await off(diag.health, await ready()))


@need('viewer')
async def find(r): return J(await off(diag.find_sessions, await ready(), dict(r.query)))


@need('viewer')
async def diagnose(r): return J(await off(diag.diagnose, await ready(), dict(r.query)))


@need('operator')
async def tep(r):
    b = await r.json(); S.audit(r['u']['name'], 'test.tep', size=b.get('size')); return J(await off(diag.tep_mtu, await ready(), b.get('size', 1572)))


@need('operator')
async def trace(r):
    b = await r.json(); S.audit(r['u']['name'], 'test.traceflow', **{k: b.get(k) for k in ('src', 'dst', 'proto', 'port')}); return J(await off(diag.traceflow, await ready(), b))


@need('operator')
async def snapshot(r):
    f, ids = await ready(), r.query.get('ids', '').split(','); xs = [f.idx[i] for i in ids if i in f.idx][:20]
    if not xs: raise ValueError('대상을 고르십시오')
    S.audit(r['u']['name'], 'snapshot', targets=[x['name'] for x in xs])
    def mk():
        b = io.BytesIO()
        with zipfile.ZipFile(b, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('health.json', json.dumps(diag.health(f), ensure_ascii=False, indent=1))
            for x in xs:
                for k, t, fn in inspect_.VIEWS.get(x['kind'], []):
                    try: o = fn(f, x)
                    except Exception as e: o = {'raw': '조회 실패: %s' % e}
                    tx = o.get('raw') or '\n'.join('\t'.join(str(c.get('v') if isinstance(c, dict) else c) for c in w) for w in [o['cols']] + o['rows'])
                    z.writestr('%s-%s/%s.txt' % (x['kind'], ''.join(c if c.isalnum() or c in '.-' else '_' for c in x['name']), k), t + '\n' + o.get('note', '') + '\n\n' + tx)
        return b.getvalue()
    return web.Response(body=await off(mk), headers={'Content-Disposition': 'attachment; filename="snapshot-%s.zip"' % time.strftime('%Y%m%d-%H%M%S'), 'Content-Type': 'application/zip'})


@need('viewer')
async def cap_tcp(r): n = point(r); return J(await off(diag.tcp, C.path(r.match_info['cid'], n)))


@need('admin')
async def hostkeys(r):
    if r.method == 'POST': b = await r.json(); S.q('delete from hostkey where host=?', b['host']); S.audit(r['u']['name'], 'hostkey.reset', host=b['host']); load()
    return J(S.q('select * from hostkey'))


async def password(r):
    u = S.who(r.cookies.get('nt', ''))
    if not u: return J({'error': '로그인이 필요합니다'}, 401)
    b = await r.json(); S.sessions.pop(await off(S.login, u['name'], b['old'], r.remote), None); await off(S.set_user, u['name'], b['new'], u['role']); S.audit(u['name'], 'password'); return J({'ok': 1})


async def topper(i):
    last = 0
    while LIVE.get(i):
        try:
            f = fab(); h = f.idx.get(i[4:])
            if not h or h['kind'] != 'host': raise ValueError('없는 호스트입니다')
            t, d = await off(f.top(h).next, last); last = t; msg = {'t': t, 'top': d}
        except Exception as e: msg = {'t': time.time(), 'error': str(e) or type(e).__name__}; await asyncio.sleep(3)
        for w in list(LIVE.get(i, ())):
            try: await asyncio.wait_for(w.send_json(msg), 3)
            except Exception: LIVE.get(i, set()).discard(w)
    LIVE.pop(i, None); f = FAB; t = f and f.tops.pop(i[4:], None)
    if t: t.stop = True


LIVE = {}      # 대상별 수집기 하나를 여러 화면이 함께 쓴다


IVS = {}


async def poller(i):
    prev = None
    while LIVE.get(i):
        t0 = time.time()
        try:
            f = fab(); x = f.idx.get(i)
            if not x: raise ValueError('없는 대상입니다')
            g, c = await off(f.sample, x); t = time.time()
            out = dict(g); dt = t - prev[0] if prev else 0
            if dt > 0:
                for k, v in c.items():
                    if k not in prev[1]: continue
                    d = (v - prev[1][k]) / dt
                    if d < 0: continue                     # 카운터 초기화
                    if k == 'rx_bytes': out['수신 Mbps'] = d * 8e-6
                    elif k == 'tx_bytes': out['송신 Mbps'] = d * 8e-6
                    elif k == 'rx_packets': out['수신 pps'] = d
                    elif k == 'tx_packets': out['송신 pps'] = d
                    elif k == 'drop': out['드롭 pps'] = d
                    elif k.startswith('b:'): out[k[2:]] = d * 8e-6
                    elif k.startswith('r:'): out[k[2:]] = d
                    elif k.startswith('d:') and (d > 0 or not k.startswith('d:rx_') and not k.startswith('d:tx_')): out['드롭 %s/s' % k[2:]] = d
            prev = (t, c); msg = {'t': t, 'v': {k: round(v, 3) for k, v in out.items()}, 'cost': round(t - t0, 2)}
        except Exception as e:
            msg = {'t': time.time(), 'error': str(e) or type(e).__name__, 'cost': round(time.time() - t0, 2)}
        for w in list(LIVE.get(i, ())):
            try: await asyncio.wait_for(w.send_json(msg), 3)
            except Exception: LIVE.get(i, set()).discard(w)
        await asyncio.sleep(max(.2, min(IVS.get(i, {}).values() or [5]) - (time.time() - t0)))
    LIVE.pop(i, None)


@need('viewer')
async def live(r):
    top = bool(r.query.get('top')); x = target(r); iv = min(30, max(1, float(r.query.get('iv', 2)))); ws = web.WebSocketResponse(heartbeat=20); await ws.prepare(r)
    i = ('top:' if top else '') + x['id']; first = i not in LIVE
    if first and len(LIVE) >= 12: await ws.send_json({'t': time.time(), 'error': '동시에 볼 수 있는 대상은 12개입니다', 'cost': 0}); await ws.close(); return ws
    LIVE.setdefault(i, set()).add(ws); IVS.setdefault(i, {})[ws] = iv
    if first: asyncio.create_task(topper(i) if top else poller(i))
    tok = r.cookies.get('nt', '')
    try:
        while not ws.closed:
            try:
                m = await ws.receive(timeout=30)
                if m.type in (WSMsgType.CLOSE, WSMsgType.CLOSED, WSMsgType.CLOSING, WSMsgType.ERROR): break
            except asyncio.TimeoutError: pass
            if not S.who(tok): await ws.close(); break
    finally: LIVE.get(i, set()).discard(ws); IVS.get(i, {}).pop(ws, None)
    return ws


@need('operator')
async def cap_start(r):
    b = await r.json(); return J({'id': await off(C.start, r['u']['name'], b['points'], b.get('expr', ''), b.get('secs', 15))})


@need('viewer')
async def cap_list(r): return J([dict(json.loads(x['doc']), state=x['state']) for x in S.q('select doc,state from cap order by t desc limit 50')])


def cap(r):
    d = C.get(r.match_info['cid'])
    if not d: raise ValueError('없는 캡처입니다')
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
    if not 0 <= n < len(d['points']): raise ValueError('없는 지점입니다')
    return n


@need('operator')
async def cap_packets(r): return J(await off(C.packets, r.match_info['cid'], point(r)))


@need('operator')                      # pcap에는 업무 데이터가 들어 있을 수 있어 캡처 권한자만 다운로드한다
async def cap_file(r):
    n = point(r); p = C.path(r.match_info['cid'], n); S.audit(r['u']['name'], 'capture.download', id=r.match_info['cid'], point=n)
    if not os.path.exists(p): raise ValueError('파일이 없습니다')
    return web.FileResponse(p, headers={'Content-Disposition': 'attachment; filename="%s-%02d.pcap"' % (r.match_info['cid'], n), 'Content-Type': 'application/vnd.tcpdump.pcap'})


@need('operator')
async def cap_zip(r):
    d = cap(r); S.audit(r['u']['name'], 'capture.case', id=d['id']); p = os.path.join(C.dir, d['id'], 'case.zip')
    def mk():
        with zipfile.ZipFile(p, 'w', zipfile.ZIP_DEFLATED) as z:
            z.writestr('capture.json', json.dumps(d, ensure_ascii=False, indent=1)); z.writestr('compare.json', json.dumps(C.compare(d['id']), ensure_ascii=False, indent=1))
            for n, _ in enumerate(d['points']):
                if os.path.exists(C.path(d['id'], n)): z.write(C.path(d['id'], n), '%02d.pcap' % n)
    await off(mk); return web.FileResponse(p, headers={'Content-Disposition': 'attachment; filename="case-%s.zip"' % d['id']})


@need('admin')
async def conf_get(r):
    c = S.get('target') or {}; return J(dict({k: ('' if k in SECRET else c.get(k, '')) for k in KEYS}, saved=[k for k in SECRET if c.get(k)]))


@need('admin')
async def conf_put(r):
    b, old = await r.json(), S.get('target') or {}
    c = {k: (b.get(k) or (old.get(k, '') if k in SECRET else '')) for k in KEYS}
    if not c['manager'] or not all(ch.isalnum() or ch in '.-' for ch in c['manager']): raise ValueError('NSX Manager 주소를 확인하십시오')
    if c['manager'] != old.get('manager') and not b.get('nsx_pw'): raise ValueError('Manager 주소를 바꾸면 암호를 다시 넣어야 합니다')
    for n, l in enumerate(c['overrides'].splitlines(), 1):
        w = l.split(None, 2)
        try: ipaddress.ip_address(w[1]); good = len(w) == 3 and w[0] in ('edge', 'edgeroot', 'host')
        except (ValueError, IndexError): good = False
        if l.strip() and not good: raise ValueError('장비별 암호 %d번째 줄의 형식이 맞지 않습니다(종류 IP 암호)' % n)
    if C.run: raise ValueError('캡처가 끝난 뒤 바꿀 수 있습니다')
    t = Fabric(S, c)
    await off(t.nsx.get, '/api/v1/node'); t.close(); S.put('target', c); load(); S.audit(r['u']['name'], 'config', manager=c['manager']); return J({'ok': 1})


@need('admin')
async def users(r):
    if r.method == 'POST':
        b = await r.json()
        if b['name'] == r['u']['name'] and b['role'] != 'admin': raise ValueError('자기 권한은 낮출 수 없습니다')
        await off(S.set_user, b['name'], b['pw'], b['role']); S.audit(r['u']['name'], 'user.set', name=b['name'], role=b['role'])
    return J(S.q('select name,role from user'))


@need('admin')
async def audit(r): return J(S.q('select * from audit order by t desc limit 200'))


async def index(r): return web.FileResponse(os.path.join(STATIC, 'index.html'))


def make_cert():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as se
    from cryptography.hazmat.primitives.asymmetric import ec
    k, c = os.path.join(S.root, 'tls.key'), os.path.join(S.root, 'tls.crt')
    if not os.path.exists(c):
        key = ec.generate_private_key(ec.SECP256R1()); n = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, 'nsx-troubleshooter')]); now = datetime.datetime.now(datetime.timezone.utc)
        crt = x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=820)).add_extension(x509.SubjectAlternativeName([x509.DNSName('nsx-troubleshooter')]), False).sign(key, hashes.SHA256())
        fd = os.open(k, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); os.write(fd, key.private_bytes(se.Encoding.PEM, se.PrivateFormat.PKCS8, se.NoEncryption())); os.close(fd)
        open(c, 'wb').write(crt.public_bytes(se.Encoding.PEM))
    x = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); x.load_cert_chain(c, k); return x


async def up(app):
    app['tlock'], app['hlock'] = asyncio.Lock(), asyncio.Lock(); load()
    if FAB: app['cl'] = asyncio.create_task(off_bg(C.cleanup_stale))


async def off_bg(f): return await off(f)


async def down(app):
    for d in C.run.values(): d['stop'] = True
    for _ in range(60):
        if not C.run: break
        await asyncio.sleep(.5)


def app():
    a = web.Application(middlewares=[guard], client_max_size=1 << 16); a.on_startup.append(up); a.on_shutdown.append(down); g, p = a.router.add_get, a.router.add_post
    g('/', index); a.router.add_static('/static', STATIC); p('/api/login', login); p('/api/logout', logout); g('/api/me', me); g('/api/tree', tree)
    g('/api/sessions/{id}', sessions); g('/api/live/{id}', live); p('/api/cap', cap_start); g('/api/cap', cap_list); g('/api/cap/{cid}', cap_get); p('/api/cap/{cid}/stop', cap_stop)
    g('/api/cap/{cid}/compare', cap_compare); g('/api/cap/{cid}/zip', cap_zip); g('/api/cap/{cid}/{n:\\d+}/packets', cap_packets); g('/api/cap/{cid}/{n:\\d+}.pcap', cap_file)
    g('/api/views/{id}', views); g('/api/view/{id}/{v}', view); g('/api/health', health); g('/api/find', find); g('/api/diagnose', diagnose); p('/api/tep', tep); p('/api/trace', trace); g('/api/snapshot', snapshot)
    g('/api/cap/{cid}/{n:\\d+}/tcp', cap_tcp); g('/api/hostkeys', hostkeys); p('/api/hostkeys', hostkeys); p('/api/password', password)
    g('/api/conf', conf_get); p('/api/conf', conf_put); g('/api/users', users); p('/api/users', users); g('/api/audit', audit); return a


if __name__ == '__main__':
    import logging; logging.getLogger('paramiko').setLevel(logging.CRITICAL)
    if sys.argv[1:2] == ['adduser']:          # 암호는 명령행이 아니라 표준 입력으로 받는다
        S.set_user(sys.argv[2], sys.stdin.readline().rstrip('\n'), sys.argv[3]); print('ok'); sys.exit()
    web.run_app(app(), host=os.environ.get('NT_HOST', '0.0.0.0'), port=int(os.environ.get('NT_PORT', 8443)), ssl_context=make_cert(), access_log=None)
