"""NSX API와 장비 SSH. 실행하는 명령은 전부 이 파일에 고정되어 있고, 인자는 검증한 값만 들어간다."""
import shlex, base64, collections, concurrent.futures as cf, hashlib, json, re, threading, time
import paramiko, requests, urllib3
from esxtop import Esxtop
from vsphere import VC, VMC, Pin
urllib3.disable_warnings()
UUID = re.compile(r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$')
NAME = re.compile(r'^[A-Za-z0-9_.()@ -]{1,90}$')


STAT = {'api': 0, 'ssh': 0, 'vc': 0, 'last': 0}      # 장비로 나간 호출 수


def hit(k): STAT[k] += 1; STAT['last'] = time.time()


CALLS, CSEQ, CLK = collections.deque(maxlen=600), [0], threading.Lock()


class call:
    """장비로 나간 호출 하나. 화면의 진행 표시와 Device Activity가 보여 준다. 암호는 명령에 들어가지 않는다."""
    def __init__(self, dev, via, what):
        with CLK: CSEQ[0] += 1; self.d = {'n': CSEQ[0], 't': time.time(), 'dev': dev, 'via': via, 'what': re.sub(r'\s+', ' ', what)[:160], 'ms': None, 'err': ''}; CALLS.append(self.d)

    def __enter__(self): return self

    def __exit__(self, a, b, c): self.d['ms'] = int(1000 * (time.time() - self.d['t'])); self.d['err'] = str(b)[:120] if b else ''; self.d['v'] = CSEQ[0] = CSEQ[0] + 1


AUTH = collections.defaultdict(threading.Lock)      # 같은 장비에 동시에 로그인하면 인증이 실패할 수 있어 한 번에 하나씩


GATE = threading.BoundedSemaphore(8)      # 어플라이언스 전체에서 장비로 동시에 나가는 명령 수
SYNCPAR = 4      # 동기화가 동시에 접속하는 장비 수


def bounded(kind, cmd, n):
    """장비에서 n초 안에 반드시 끝나게 한다. 연결이 끊기거나 어플라이언스가 죽어도 남지 않는다.
    ESX의 timeout은 자식 프로세스를 남기므로(실측) 프로세스 묶음 전체를 끝내는 감시를 붙인다. Edge의 timeout은 묶음을 끝낸다."""
    if kind == 'host': return "( trap 'kill $S 2>/dev/null; exit' TERM; sleep %d & S=$!; wait $S; kill -9 -- -$$ ) >/dev/null 2>&1 </dev/null & W=$!; { %s\n}; R=$?; kill $W 2>/dev/null; exit $R" % (n, cmd)
    if kind == 'edgeroot': return 'timeout -k 5 %d bash -c %s' % (n, shlex.quote(cmd))
    return cmd


KEEP_LOGIN = 30 * 86400      # 화면에서 한 장비 로그인을 유지하는 기간


class SSH:
    """장비 하나에 연결 하나를 유지하고 채널만 새로 연다."""
    def __init__(self, store, host, user, pw):
        self.store, self.host, self.user, self.pw = store, host, user, pw
        self.sh, self.prompt, self.shlock = None, None, threading.RLock()
        self.t, self.lock, self.bad_until, self.err = None, threading.Lock(), 0, ''
        self.last, self.busy = time.time(), 0; self.kind = ''
        self.slots = threading.BoundedSemaphore(2)      # Edge는 동시 채널이 많으면 거절한다

    def transport(self):
        with self.lock, AUTH[self.host]:
            if self.t and self.t.is_active():
                return self.t
            if time.time() < self.bad_until:          # 인증 실패 반복으로 장비 계정이 잠기지 않게
                raise RuntimeError('Waiting to retry SSH: ' + self.err)
            t = None
            try:
                import socket
                t = paramiko.Transport(socket.create_connection((self.host, 22), 8))
                t.start_client(timeout=12)
                self.store.check_hostkey(self.host, 'SHA256:' + base64.b64encode(hashlib.sha256(t.get_remote_server_key().asbytes()).digest()).decode())
                try:
                    t.auth_password(self.user, self.pw, fallback=False)
                except paramiko.BadAuthenticationType:
                    t.auth_interactive(self.user, lambda a, b, p: [self.pw] * len(p))
                t.set_keepalive(20); self.t = t
                return t
            except Exception as e:
                if t: t.close()
                self.err = '%s@%s %s' % (self.user, self.host, e or type(e).__name__)
                self.bad_until = time.time() + (300 if isinstance(e, paramiko.AuthenticationException) else 15)
                raise RuntimeError('SSH failed: ' + self.err)

    def channel(self):
        for n in range(8):
            try: return self.transport().open_session(timeout=10)
            except paramiko.ChannelException:
                if n == 7: raise RuntimeError('%s does not open more SSH channels' % self.host)
                time.sleep(.3 * (n + 1))

    def run(self, cmd, timeout=40):
        hit('ssh'); self.busy += 1; c0 = cmd; cmd = bounded(self.kind, cmd, int(timeout) + 5)
        try:
            with GATE, call(self.host, {'host': 'SSH (ESX)', 'edgeroot': 'SSH (Edge root)'}.get(self.kind, 'CLI'), c0): return self._run(cmd, timeout)
        finally: self.busy -= 1; self.last = time.time()

    def _run(self, cmd, timeout):
        with self.slots:
            ch = self.channel()
            try:
                ch.settimeout(timeout); ch.set_combine_stderr(True); ch.exec_command(cmd); out = b''; end = time.time() + timeout
                while True:
                    d = ch.recv(65536)
                    if not d: break
                    out += d
                    if len(out) > 32 << 20 or time.time() > end: raise RuntimeError('Command output too large or timed out')
                return out.decode(errors='replace')
            finally:
                ch.close()

    def cli(self, cmd, timeout=60):
        """NSX CLI 세션 하나를 열어 두고 명령만 이어 보낸다. 명령마다 새로 띄우면 Edge 서비스 코어를 많이 쓴다(실측)."""
        hit('ssh'); self.busy += 1
        try:
            with GATE, call(self.host, 'CLI', cmd): return self._cli(cmd, timeout)
        finally: self.busy -= 1; self.last = time.time()

    def _cli(self, cmd, timeout):
        with self.shlock:
            for n in (0, 1):
                try:
                    if not self.sh or self.sh.closed or not self.t or not self.t.is_active():
                        self.sh = self.channel(); self.sh.get_pty('vt100', 1000, 20000); self.sh.invoke_shell(); self.prompt = None; o = self._read(25); self.prompt = o.rstrip('\n').split('\n')[-1].strip()
                        if not re.match(r'^[\w.-]+[>#]$', self.prompt): raise RuntimeError('%s: not an NSX CLI prompt' % self.host)
                    self.sh.send(cmd + '\n'); o = self._read(timeout)
                    return o.split('\n', 1)[-1].rsplit(self.prompt, 1)[0]
                except Exception as e:
                    if self.sh: self.sh.close()
                    self.sh = None
                    if n or isinstance(e, TimeoutError) or 'SSH' in str(e): raise RuntimeError('%s: %s' % (self.host, str(e) or 'Response timed out: ' + cmd))

    def _read(self, timeout):
        b, end = b'', time.time() + timeout; self.sh.settimeout(5)
        while True:
            try: d = self.sh.recv(1 << 17)
            except TimeoutError: d = None
            if d == b'': raise RuntimeError('Connection lost')
            if d:
                b += d; tail = re.sub(r'\x1b\[[0-9;?]*[a-zA-Z]|\r', '', b[-400:].decode(errors='replace')).split('\n')[-1].strip()
                if tail == self.prompt if self.prompt else re.match(r'^[\w.-]+[>#]$', tail): break
            if time.time() > end or len(b) > 64 << 20: raise TimeoutError('Response timed out')
        return re.sub(r'\x1b\[[0-9;?]*[a-zA-Z]|\r', '', b.decode(errors='replace'))

    def close(self):
        if self.sh:
            try: self.sh.close()
            except Exception: pass
            self.sh = None
        if self.t: self.t.close(); self.t = None

    def idle(self, s): return bool(self.t) and not self.busy and time.time() - self.last > s


def js(t):
    i = min([x for x in (t.find('['), t.find('{')) if x >= 0] or [-1])
    if i < 0: raise RuntimeError('Not JSON output: ' + t.strip()[:160])
    r = json.JSONDecoder().raw_decode(t[i:])[0]
    return r[k] if isinstance(r, dict) and len(r) == 1 and UUID.match(k := next(iter(r))) else r      # NSX Manager 경유 CLI는 노드 UUID로 한 번 감싼다


def num(v):
    m = re.match(r'\s*(-?[0-9.]+)', str(v)); return float(m.group(1)) if m else 0.0


class NSX:
    def __init__(self, c):
        self.b, self.auth, self.verify = 'https://' + c['manager'], (c['nsx_user'], c['nsx_pw']), bool(c.get('verify'))
        self.s = threading.local(); self.bad = 0; self.fp = c.get('fp')

    def get(self, p, **kw):
        if time.time() < self.bad: raise RuntimeError('Waiting to retry after NSX authentication failure')
        if not hasattr(self.s, 's'): self.s.s = requests.Session(); self.s.s.auth = self.auth; self.s.s.verify = self.verify; self.s.s.headers['Connection'] = 'close'; self.fp and self.s.s.mount('https://', Pin(self.fp))
        hit('api')
        with call(self.b[8:], 'NSX API', 'GET ' + p): r = self.s.s.get(self.b + p, timeout=25, **kw)
        if r.status_code in (401, 403): self.bad = time.time() + 300
        if r.status_code != 200: raise RuntimeError('NSX API %s %s' % (r.status_code, p.split('?')[0]))
        return r.json()

    def req(self, m, p, **kw):
        hit('api')
        with requests.Session() as s:
            if self.fp: s.mount('https://', Pin(self.fp))
            r = s.request(m, self.b + p, auth=self.auth, verify=self.verify, timeout=25, **kw)
        if r.status_code not in (200, 201): raise RuntimeError('NSX API %s %s %s' % (r.status_code, p, r.text[:200]))

    def all(self, p):
        out, cur = [], ''
        while True:
            j = self.get(p + ('&' if '?' in p else '?') + 'page_size=500' + ('&cursor=' + cur if cur else '')); out += j.get('results', []); cur = j.get('cursor', '')
            if not cur: return out


class Fabric:
    """대상 트리와 장비 연결."""
    def __init__(self, store, c, px=''):
        self.store, self.c, self.nsx, self.px = store, c, NSX(c), px      # px: 두 번째 NSX부터 개체 ID 앞에 붙는 인스턴스 표시(예: n2~). 첫 NSX는 빈 값이라 기존 ID 그대로
        self.conns, self.lock, self.tree_, self.idx = {}, threading.Lock(), None, {}
        self.pool, self.tops, self.perf = cf.ThreadPoolExecutor(16), {}, {}; self.sstop = threading.Event()
        self.cache = __import__('os').path.join(store.root, 'tree-%s.json' % px.strip('~') if px else 'tree.json')
        self.snap, self.topo_, self.raw = {}, (0, None), None
        self.stat, self.via, self.vc, self.vcinv, self.central = {}, {}, {}, {}, None
        self.mem, self.ovc, self.hlocks, self.lazy = {}, (0, None), collections.defaultdict(threading.Lock), False      # mem: 화면에서 로그인한 암호. 암호화해 저장하고 30일 뒤 지운다(재시작해도 유지)
        try: self.mem = {tuple(k.split('|', 1)): tuple(v) for k, v in (store.get('devlogin') or {}).items() if v[2] > time.time()}
        except Exception: self.mem = {}
        self.vcs = {v['id']: VC(v) for v in c.get('vcenters') or [] if not v.get('off')}

    def ssh(self, kind, ip):
        with self.lock:
            if (kind, ip) not in self.conns:
                eu, ep = self.c.get('edge_user') or 'admin', self.c.get('edge_pw') or ''
                if not ep and self.c.get('same_edge', True): eu, ep = self.c['nsx_user'], self.c['nsx_pw']      # 같은 암호면 NSX만 등록해도 Edge에 직접 접속한다
                u, p = {'edge': (eu, ep), 'edge2': (eu, ep), 'edgeroot': ('root', self.c.get('edge_root_pw', '')), 'host': ('root', self.c.get('host_pw', ''))}[kind]
                for l in (self.c.get('overrides') or '').splitlines():      # 종류 IP 암호 — 장비마다 암호가 다를 때
                    w = l.split(None, 2)
                    if len(w) == 3 and w[1] == ip and w[0] == {'edge2': 'edge'}.get(kind, kind): p = w[2]
                m = self.mem.get((kind.replace('edge2', 'edge'), ip)) or self.mem.get((kind.replace('edge2', 'edge'), '*'))
                if m and m[2] > time.time(): u, p = m[0], m[1]
                if not p: raise RuntimeError('%s login required (%s)' % ({'edge': 'Edge CLI', 'edge2': 'Edge CLI', 'edgeroot': 'Edge root', 'host': 'ESX root'}[kind], ip))
                self.conns[(kind, ip)] = SSH(self.store, ip, u, p); self.conns[(kind, ip)].kind = kind
            return self.conns[(kind, ip)]

    def can(self, kind, ip):
        """이 장비에 로그인할 암호가 있는가: 저장한 것, 장비별 암호, 화면에서 로그인한 것(30일)"""
        m = self.mem.get((kind, ip)) or self.mem.get((kind, '*'))
        return bool(m and m[2] > time.time() or self.c.get({'edgeroot': 'edge_root_pw', 'host': 'host_pw'}[kind]) or any(l.split(None, 2)[:2] == [kind, ip] for l in (self.c.get('overrides') or '').splitlines()))

    def esx(self, ip):
        m = self.mem.get(('host', ip)); p = m[1] if m and m[2] > time.time() else next((w[2] for w in (l.split(None, 2) for l in (self.c.get('overrides') or '').splitlines()) if len(w) == 3 and w[:2] == ['host', ip]), self.c.get('host_pw', ''))
        n = SSH(self.store, ip, 'root', p); n.kind = 'host'; return n

    def fresh(self, kind, ip):
        a = self.ssh(kind, ip); n = SSH(self.store, a.host, a.user, a.pw); n.kind = kind; return n

    def need(self, ids):
        """이 대상들을 캡처하기 전에 로그인해야 하는 장비"""
        o = {}
        for i in ids:
            x = self.idx.get(str(i).split('#')[0])
            if not x: continue
            e = x['kind'] in ('lif', 'pport'); ip = x['edge'] if e else x.get('host'); k = 'edgeroot' if e else 'host'
            if not ip: continue
            try: self.ssh(k, ip)
            except RuntimeError: n = next((z['name'] for z in self.idx.values() if z['kind'] in ('edge', 'host') and z['ip'] == ip), ip); o[(k, ip)] = {'kind': k, 'ip': ip, 'name': n}
        return list(o.values())

    def save_mem(self):
        now = time.time(); self.mem = {k: v for k, v in self.mem.items() if v[2] > now}
        self.store.put('devlogin', {'%s|%s' % k: list(v) for k, v in self.mem.items()})

    def forget(self):
        with self.lock:
            n = len(self.mem); self.mem = {}; self.save_mem()
            for k in list(self.conns): self.conns.pop(k).close()
        return n

    def unlock(self, kind, ip, user, pw):
        """화면에서 받은 암호로 로그인해 보고, 되면 30일 동안 암호화해 저장한다(어플라이언스를 다시 시작해도 유지)."""
        if not ip: raise ValueError('Select a device')
        SSHT = SSH(self.store, ip, user, pw); SSHT.transport(); SSHT.close()
        with self.lock:
            self.mem[(kind, ip)] = (user, pw, time.time() + KEEP_LOGIN); self.save_mem()
            for k in [k for k in self.conns if k[1] == ip and k[0].replace('edge2', 'edge') == kind]: self.conns.pop(k).close()
        if kind == 'edge':
            self.via.pop(ip, None); x = next((x for x in self.idx.values() if x['kind'] == 'edge' and x['ip'] == ip), None)
            if x: x['via'], x['why'] = 'direct', ''
        if kind == 'host':
            x = next((x for x in self.idx.values() if x['kind'] == 'host' and x['ip'] == ip), None)
            if x: self.load_host(x)

    def load_host(self, x):
        """호스트 한 대의 vNIC, uplink, DFW 필터를 SSH로 읽어 목록에 합친다."""
        with self.hlocks[x['id']]:
            if x.get('via') == 'ssh': return x
            n = self._host({'name': x['name'], 'ip': x['ip'], 'node': x.get('node') or x['id'].split(':', 1)[1], 'children': []})
            old = {c['name']: c for c in x['children'] if c['kind'] == 'vm'}
            for c in n['children']:
                if c['kind'] == 'vm' and c['name'] in old: o = old.pop(c['name']); c.update({k: o[k] for k in ('id', 'vc', 'mo', 'on', 'ip', 'vcpu', 'ram') if k in o})
            x['children'] = n['children'] + list(old.values()); x['via'] = 'ssh'; x.pop('nossh', None); x.pop('lazy', None)
            def walk(y):
                if self.px and not y['id'].startswith(self.px): y['id'] = self.px + y['id']
                self.idx[y['id']] = y
                for z in y.get('children', []): walk(z)
            walk(x); return x

    def pfx(self):
        """두 번째 NSX부터: 트리의 모든 개체 ID 앞에 인스턴스 표시를 붙인다(이미 붙은 것은 그대로)."""
        if not self.tree_: return
        self.tree_['px'] = self.px
        if not self.px: return
        def walk(x):
            if not str(x.get('id', '')).startswith(self.px): x['id'] = self.px + x['id']
            for y in x.get('children', []): walk(y)
        for x in self.tree_.get('mgr', []) + self.tree_.get('edges', []) + self.tree_.get('hosts', []): walk(x)

    def ensure(self, hostid):
        x = self.idx.get(self.px + 'host:' + (hostid or ''))
        if x and x.get('lazy'):
            try: self.load_host(x)
            except Exception as e: x['nossh'] = str(e); x.pop('lazy', None)
        return x

    def cli(self, ip, cmd, **k):
        if self.via.get(ip): return self.ccli(ip, cmd, **k)
        return self.ssh('edge', ip).cli(cmd, **k)

    def cli2(self, ip, cmd): return self.ccli(ip, cmd) if self.via.get(ip) else self.ssh('edge2', ip).cli(cmd)

    def ccli(self, ip, cmd, timeout=60):
        """NSX Manager 경유 CLI — Edge 암호 없이 NSX 계정으로 Edge 명령을 실행한다(명령 하나에 수 초)."""
        with self.lock:
            if not self.central: self.central = SSH(self.store, self.c['manager'], self.c['nsx_user'], self.c['nsx_pw'])
        end = time.time() + 120
        while True:
            o = self.central.cli('on %s exec %s' % (self.via[ip], cmd), timeout=timeout)
            if 'Please retry the command' not in o: break
            if time.time() > end: raise RuntimeError('NSX Manager did not prepare the remote CLI')
            time.sleep(3)
        if o.lstrip().startswith('%') or re.search(r'^% ', o[:200], re.M): raise RuntimeError('Command not supported through the NSX Manager CLI: ' + cmd)
        return o

    def route(self, ip, node):
        """Edge마다 접속 방법을 고른다: 직접 CLI → NSX Manager 경유 CLI"""
        self.via.pop(ip, None)
        try: self.ssh('edge', ip).transport(); return 'direct', ''
        except Exception as e:
            self.via[ip] = node; return 'central', str(e)

    def close(self):
        for t in self.tops.values(): t.stop = True
        for s in list(self.conns.values()) + ([self.central] if self.central else []): s.close()
        for v in self.vcs.values(): v.close()

    def lif_name(self, u):
        return next((x['name'] for x in list(self.idx.values()) if x['kind'] == 'lif' and x['lif'] == u), u[:8])

    def pstat(self, ip, p):
        n = p.get('name', '')
        if not NAME.match(n): return {}
        s = js(self.cli(ip, 'get physical-port %s stats verbose | json' % n)); q = s.get('queues') or []
        return {'rx_errors': sum(z.get('rx_errors', 0) for z in q), 'tx_drops': sum(z.get('tx_drops', 0) for z in q), 'rx_misses': s.get('rx_misses', ''), 'rx_nombufs': s.get('rx_nombufs', '')}

    def top(self, h):
        with self.lock:
            t = self.tops.get(h['id'])
            if not t or t.stop: t = self.tops[h['id']] = Esxtop(self.esx(h['ip']), getattr(self, 'jobs', None))
            return t

    def reap(self, sec, force=False):
        """쓰지 않는 연결을 끊는다 — 운영 장비에 세션과 CLI 프로세스를 남기지 않는다."""
        for s in list(self.conns.values()) + ([self.central] if self.central else []):
            if s.idle(sec) or force and s.t: s.close()
        for v in self.vcs.values():
            if v.s and (force or not v.busy and time.time() - v.last > sec): v.close()
        if force:
            for t in self.tops.values(): t.stop = True

    def opened(self): return sum(bool(s.t and s.t.is_active()) for s in list(self.conns.values()) + ([self.central] if self.central else [])) + sum(bool(v.s) for v in self.vcs.values()) + sum(not t.stop for t in self.tops.values())

    def save(self):
        with open(self.cache + '.tmp', 'w') as h: json.dump({'tree': self.tree_, 'via': self.via, 'lazy': self.lazy, 'raw': self.raw}, h, ensure_ascii=False)
        __import__('os').replace(self.cache + '.tmp', self.cache)

    def restore(self):
        """마지막으로 읽은 목록을 쓴다. 시작하거나 로그인할 때 장비에 접속하지 않는다."""
        try: d = json.load(open(self.cache))
        except (OSError, ValueError): return
        if d['tree'].get('manager') != self.c['manager'] or not d.get('raw'): return
        self.tree_, self.via, self.lazy, self.vc = d['tree'], d['via'], d['lazy'], d['tree'].get('vc') or {}; self.pfx(); self.vcinv = {i: v for i, v in self.vc.items() if v.get('hosts') and i in self.vcs}; idx = {}
        def walk(x):
            idx[x['id']] = x
            for y in x.get('children', []): walk(y)
        for x in self.tree_['mgr'] + self.tree_['edges'] + self.tree_['hosts']: walk(x)
        for x in self.tree_['hosts']:      # 저장한 트리가 '로그인 필요'였어도 지금 로그인이 있으면 다시 읽을 수 있게
            if str(x.get('nossh', '')).startswith('ESX root login required') and self.can('host', x.get('ip')): x.pop('nossh', None); x['lazy'] = True
            elif not x.get('nonsx') and not x.get('nossh') and not x.get('error') and x.get('ip') and not self.can('host', x['ip']): x['nossh'] = 'ESX root login required (%s)' % x['ip']; x['via'] = 'vc'; x.pop('lazy', None)
        self.idx = idx
        if d.get('raw'):
            import diag
            self.raw = d['raw']; self.topo_ = (self.tree_['t'], diag.Topo(self, self.raw))

    def topo(self):
        """동기화할 때 저장한 NSX 구성(세그먼트, NAT, VS, Pool, VIF)"""
        if not self.topo_[1]: raise RuntimeError('Sync the inventory first (Sync Inventory)')
        return self.topo_[1]

    def sync(self, scope='all', step=lambda *a: None):
        """인벤토리 동기화. scope: all, nsx, vCenter id. 끝나면 모든 연결을 끊는다."""
        import diag, ff
        t0, c0, old = time.time(), dict(STAT), {i: (x['kind'], x['name']) for i, x in self.idx.items() if x['kind'] in ('edge', 'host', 'vm', 'sr', 'lb')}
        if not self.tree_: scope = 'all'
        try:
            with self.hlocks['sync']:
                if scope in ('all', 'nsx'):
                    step('Reading the NSX configuration'); raw = diag.Topo.read(self); n = self.nsx.all('/api/v1/transport-nodes'); kind = lambda x: (x.get('node_deployment_info') or {}).get('resource_type')
                    c = {'segs': len(raw['seg']), 'vs': len(raw['vs']), 't1': len(raw['t1']), 'edges': sum(kind(x) == 'EdgeNode' for x in n), 'hosts': sum(kind(x) == 'HostNode' for x in n), 'vcs': len(self.vcs)}
                    over, hard = ff.check(self.total(c))
                    if hard: raise RuntimeError('This size (%s) cannot manage this environment, so the sync was not run: %s. Deploy a larger size' % (ff.L['name'], ff.say(hard)))
                    step('Reading Edges and hosts'); self.build(scope == 'all', step); self.topo_ = (time.time(), diag.Topo(self, raw)); self.raw = raw
                else:
                    step('Reading vCenter'); hs = [x for x in self.tree_['hosts'] if not x.get('nonsx')]
                    for x in hs:
                        x['children'] = [y for y in x['children'] if y['kind'] != 'vm' or y.get('children')]
                        for y in [x] + [y for y in x['children'] if y['kind'] == 'vm']:
                            for k in ('vc', 'mo', 'on', 'down'): y.pop(k, None)
                    self.tree_['hosts'] = hs + self.merge_vc(hs, {scope}); self.tree_['vc'] = self.vc; self.tree_['t'] = time.time(); self.index()
                self.topo_[1] and setattr(self.topo_[1], 'f', self)
                cnt = {'edges': len(self.tree_['edges']), 'hosts': len(self.tree_['hosts']), 'vms': sum(y['kind'] == 'vm' for x in self.tree_['hosts'] for y in x['children']), 't1': len(self.raw['t1']) if self.raw else 0, 'segs': len(self.raw['seg']) if self.raw else 0, 'vs': len(self.raw['vs']) if self.raw else 0, 'vcs': len(self.vcs)}
                self.tree_.update(cnt=cnt); over, _ = ff.check(self.total(cnt)); self.tree_.update(over=ff.say(over)); self.save()
        finally: self.reap(-1)
        new = {i: (x['kind'], x['name']) for i, x in self.idx.items() if x['kind'] in ('edge', 'host', 'vm', 'sr', 'lb')}
        return {'t': time.time(), 'scope': scope, 'sec': round(time.time() - t0, 1), 'cnt': cnt, 'over': ff.say(over), 'add': [new[i] for i in new if i not in old][:200] if old else [], 'del': [old[i] for i in old if i not in new][:200], 'nadd': sum(i not in old for i in new) if old else 0, 'ndel': sum(i not in new for i in old), 'api': STAT['api'] - c0['api'], 'ssh': STAT['ssh'] - c0['ssh'], 'vc': STAT['vc'] - c0['vc'], 'err': [v['name'] + ': ' + v['error'] for v in self.vc.values() if v.get('error')] + [x['name'] + ': ' + x['error'] for x in self.tree_['edges'] + self.tree_['hosts'] if x.get('error')]}

    def total(self, c):
        """Form factor 한도는 등록한 모든 NSX의 합계로 본다. 다른 NSX는 마지막 동기화 수를 더한다. vCenter는 등록된 전체 수."""
        oth = [f for f in (getattr(self, 'peers', None) or (lambda: []))() if f is not self]
        t = {k: v + sum(((f.tree_ or {}).get('cnt') or {}).get(k, 0) for f in oth) for k, v in c.items() if k != 'vcs'}
        t['vcs'] = c.get('vcs', 0) + sum(len(f.vcs) for f in oth); return t

    def index(self):
        idx = {}; self.pfx()
        def walk(x):
            idx[x['id']] = x
            for y in x.get('children', []): walk(y)
        for x in self.tree_['mgr'] + self.tree_['edges'] + self.tree_['hosts']: walk(x)
        self.idx = idx

    def build(self, full=True, step=lambda *a: None):
        t00 = time.time()
        ver = self.nsx.get('/api/v1/node')
        tn = self.nsx.all('/api/v1/transport-nodes')
        mgr = [{'id': 'mgr:' + n['id'], 'kind': 'mgr', 'name': n.get('display_name'), 'node': n['id'], 'ip': n.get('appliance_mgmt_listen_addr') or ''} for n in self.nsx.all('/api/v1/cluster/nodes')
               if n.get('manager_role')]
        self.ecl = {}
        for k in self.nsx.all('/api/v1/edge-clusters'):
            for m in k.get('members') or []: self.ecl[m.get('transport_node_id')] = k.get('display_name', '')
        done, total, many = [0], sum((n.get('node_deployment_info') or {}).get('resource_type') in ('EdgeNode', 'HostNode') for n in tn), len(tn) > 24
        self.lazy = sum((n.get('node_deployment_info') or {}).get('resource_type') == 'HostNode' for n in tn) > 16      # 호스트가 많으면 필요한 호스트만 접속한다
        def one(n):
            d = n.get('node_deployment_info') or {}; ip = (d.get('ip_addresses') or [''])[0]
            base = {'name': n['display_name'], 'ip': ip, 'node': n['id'], 'children': []}
            try:
                if d.get('resource_type') == 'EdgeNode':
                    dt = d.get('deployment_type') or ''      # VIRTUAL_MACHINE = Edge VM, PHYSICAL_MACHINE = Bare Metal Edge
                    base['etype'] = 'Bare Metal' if dt == 'PHYSICAL_MACHINE' else 'VM' if dt == 'VIRTUAL_MACHINE' else ''
                    if base['etype'] == 'VM': base['size'] = ((d.get('deployment_config') or {}).get('form_factor') or '').title()
                    base['cluster'] = self.ecl.get(n['id'], ''); base['via'], base['why'] = self.route(ip, n['id']); return self._edge(base)
                if d.get('resource_type') != 'HostNode': return None
                try:
                    if not self.can('host', ip): raise RuntimeError('ESX root login required (%s)' % ip)
                    if self.lazy: base.update(id='host:' + n['id'], kind='host', lazy=True, via='vc'); return base
                    h = self._host(dict(base, children=[])); h['via'] = 'ssh'; return h
                except Exception as e: base.update(id='host:' + n['id'], kind='host', nossh=str(e), via='vc'); return base
            except Exception as e:
                base.update(id='x:' + n['id'], kind='edge' if d.get('resource_type') == 'EdgeNode' else 'host', error=str(e)); return base
        def each(n):
            if self.sstop.is_set(): return None
            r = one(n); done[0] += bool(r)
            if many:        # 장비가 많으면 읽은 장비의 연결은 바로 끊는다
                with self.lock: k = [self.conns[c] for c in self.conns if r and c[1] == r['ip']]
                for s in k: s.close()
            if done[0] % 5 == 0 or done[0] == total: step('Reading Edges and hosts (%d of %d)' % (done[0], total))
            return r
        with cf.ThreadPoolExecutor(SYNCPAR) as p: nodes = [x for x in p.map(each, tn) if x]
        if self.sstop.is_set(): raise RuntimeError('Cancelled. The previous inventory was kept')
        step('Reading vCenter'); nodes += self.merge_vc([x for x in nodes if x['kind'] == 'host'], None if full else set())
        self.tree_ = {'version': ver.get('product_version'), 'manager': self.c['manager'], 'mgr': mgr, 'edges': [x for x in nodes if x['kind'] == 'edge'], 'hosts': [x for x in nodes if x['kind'] == 'host'], 't': time.time(), 'cost': round(time.time() - t00, 1), 'vc': self.vc}
        self.index()
        return self.tree_

    def merge_vc(self, hosts, only=None):
        """vCenter 목록을 합친다. SSH로 읽은 VM에는 식별자를 붙이고, 없는 VM(꺼진 VM 포함)과 NSX에 준비되지 않은 호스트를 더한다."""
        extra, self.vc, was = [], {}, self.vcinv; self.vcinv, byk = {}, {}
        for x in hosts: byk[x['ip']] = byk[x['name'].lower()] = x
        for i, v in self.vcs.items():
            try: inv = v.inventory() if only is None or i in only or i not in was else was[i]; v.ver = getattr(v, 'ver', None) or inv.get('ver', ''); v.build = getattr(v, 'build', None) or inv.get('build', '')
            except Exception as e: self.vc[i] = {'name': v.c['addr'], 'error': str(e)}; continue
            self.vcinv[i] = inv; self.vc[i] = dict(inv, name=v.c['addr'], ver=v.ver, build=v.build); by = {}
            for m in inv['vms']: by.setdefault(m['host'], []).append(m)
            for h in inv['hosts']:
                x = next((byk[k] for k in h['ips'] + [h['name'].lower()] if k in byk), None)
                if not x: x = {'id': 'vch:%s:%s' % (i, h['mo']), 'kind': 'host', 'name': h['name'], 'ip': (h['ips'] or [''])[0], 'children': [], 'nossh': 'Host not prepared for NSX', 'via': 'vc', 'nonsx': True}; extra.append(x)
                if h['state'] != 'connected': x['down'] = h['state']
                x.update(vc=i, mo=h['mo'], cluster=h['cluster'], cpu=h['cpu'], mem=h['mem'], cores=h['cores'], ram=h['ram'], mm=h['mm'], version=h['ver'])
                have = {c['name']: c for c in x['children'] if c['kind'] == 'vm'}
                for m in by.get(h['mo'], []):
                    c = have.get(m['name'])
                    if not c: c = {'id': 'vm:%s:%s' % (x['id'].split(':', 1)[1], m['mo']), 'kind': 'vm', 'name': m['name'], 'children': []}; x['children'].append(c)
                    c.update(vc=i, mo=m['mo'], on=m['on'], ip=m['ip'], vcpu=m['vcpu'], ram=m['ram'])
        return extra

    def vcsample(self, x):
        p = self.vcs[x['vc']].perf('VirtualMachine' if x['kind'] == 'vm' else 'HostSystem', [x['mo']], VMC).get(x['mo'])
        if not p or not any(k != '_t' and v for k, v in p.items()): raise RuntimeError('vCenter has no real-time values (the VM is off or was just powered on)')
        g = lambda k: (p.get(k) or [0])[-1]; n = x.get('vcpu') or x.get('cores') or 1
        r = {'CPU used %': g('cpu.usage.average') / 100, 'Memory used %': g('mem.usage.average') / 100, 'Rx Mbps': g('net.received.average') * 8 / 1000, 'Tx Mbps': g('net.transmitted.average') * 8 / 1000, 'Rx dropped pps': g('net.droppedRx.summation') / 20, 'Tx dropped pps': g('net.droppedTx.summation') / 20, 'Disk latency ms': g('disk.maxTotalLatency.latest')}
        if x['kind'] == 'vm': r['CPU Ready/vCPU %'] = g('cpu.ready.summation') / 200 / n
        r['_vt'] = str((p.get('_t') or [''])[-1])      # vCenter가 20초 단위로 만든 값의 시각. 같은 값을 새 값처럼 다시 쓰지 않도록 호출한 쪽이 비교한다
        return r

    def edgeload(self, ids):
        """NSX가 갖고 있는 Edge 상태(약 1분 간격). Edge에 접속하지 않는다."""
        def one(i):
            x = self.idx.get(i)
            if not x or x['kind'] != 'edge' or not x.get('node'): return None
            try:
                j = self.nsx.get('/api/v1/transport-nodes/%s/status' % x['node']); s = (j.get('node_status') or {}).get('system_status') or {}; c = s.get('cpu_usage') or {}; t = j.get('tunnel_status') or {}
                r = lambda k: None if c.get(k) is None else round(float(c[k]), 1)
                return {'id': i, 'status': j.get('status', ''), 'dp': r('avg_cpu_core_usage_dpdk'), 'dpx': r('highest_cpu_core_usage_dpdk'), 'sv': r('avg_cpu_core_usage_non_dpdk'), 'svx': r('highest_cpu_core_usage_non_dpdk'), 'ndp': s.get('dpdk_cpu_cores'), 'nsv': s.get('non_dpdk_cpu_cores'), 'mem': round(100 * s['mem_used'] / s['mem_total'], 1) if s.get('mem_total') else None, 'tup': t.get('up_count'), 'tdn': t.get('down_count'), 'mgmt': j.get('mgmt_connection_status', '')}
            except Exception as e: return {'id': i, 'err': str(e)}
        with cf.ThreadPoolExecutor(4) as p: return {'t': time.time(), 'rows': [z for z in p.map(one, ids[:100]) if z]}

    def _edge(self, b):
        ip = b['ip']; b.update(id='edge:' + b['node'], kind='edge')
        m = re.search(r'Version\s+([0-9.]+)', self.cli(ip, 'get version')); b['version'] = m.group(1) if m else '?'
        for p in js(self.cli(ip, 'get physical-ports | json')):
            if NAME.match(p.get('name', '')): b['children'].append({'id': 'pport:%s:%s' % (b['node'], p['name']), 'kind': 'pport', 'name': p['name'], 'edge': ip, 'lif': p['name'], 'ver': b['version']})
        # T1 · 세그먼트 · LB 수와 관계없이 명령 네 개로 읽는다(라우터마다 명령을 실행하면 수백 개 환경에서 쓸 수 없다)
        fw = {f['ifuuid'] for f in js(self.cli(ip, 'get firewall interfaces | json', timeout=180))}
        lr = js(self.cli(ip, 'get logical-routers | json', timeout=180)); lr = lr if isinstance(lr, list) else [lr]; by, sr = {}, {}
        for r in lr:
            if not str(r.get('type', '')).startswith('SERVICE_ROUTER'): continue
            r['ha'] = 'Active' if str(r.get('ha_resource_bits', '0')).strip('0') else 'Standby'      # rank는 노드 순위라 상태가 아니다(실측)
            sr[r['uuid']] = r; by[str(r.get('vrf'))] = r['uuid']
        own = {u: u for u in sr}                     # DR은 peer_vrf가 가리키는 SR에 속한다
        for r in lr:
            if str(r.get('type', '')).startswith('DISTRIBUTED_ROUTER'): own[r['uuid']] = by.get(str(r.get('peer_vrf')))
        nm = {r['uuid']: r.get('name', '') for r in lr}; ports = {}
        for p in js(self.cli(ip, 'get logical-router interfaces | json', timeout=240)):
            s = own.get(p.get('lrouter'))
            if not s or p.get('ptype') in ('cpu', 'blackhole', 'loopback') or not p.get('name') or not UUID.match(p.get('ifuuid', '')): continue
            a = p.get('ipns') or p.get('ips') or ['']; r = sr[s]
            ports.setdefault(s, []).append({'id': 'lif:%s:%s' % (b['node'], p['ifuuid']), 'kind': 'lif', 'name': p['name'], 'ptype': p['ptype'], 'router': nm.get(p['lrouter'], ''), 'ip': a[0] if isinstance(a, list) else '', 'edge': ip, 'lif': p['ifuuid'], 'sr': s, 'ha': r['ha'] if p.get('lrouter') == s else 'Distributed', 'sr_ha': r['ha'], 'gfw': p['ifuuid'] in fw, 'ver': b['version'], 'edge_name': b['name']})
        for u, r in sorted(sr.items(), key=lambda z: ('TIER0' not in z[1]['type'], z[1].get('name', ''))):
            b['children'].append({'id': 'sr:%s:%s' % (b['node'], u), 'kind': 'sr', 'name': r.get('name', u), 'rtype': 'T0' if 'TIER0' in r['type'] else 'T1', 'sr': u, 'edge': ip, 'ha': r['ha'], 'children': ports.get(u, [])})
        o = self.cli(ip, 'get load-balancers | json', timeout=120)
        for l in (js(o) if '[' in o or '{' in o else []):
            d = l.get('id') if isinstance(l.get('id'), dict) else {}; h = '%016x%016x' % (int(d.get('left', 0)), int(d.get('right', 0))); l['uuid'] = l.get('uuid') or '-'.join((h[:8], h[8:12], h[12:16], h[16:20], h[20:]))
            if UUID.match(str(l['uuid'])) and (d or l.get('uuid')): b['children'].append({'id': 'lb:%s:%s' % (b['node'], l['uuid']), 'kind': 'lb', 'name': l.get('display_name') or l['uuid'], 'edge': ip, 'lb': l['uuid'], 'ha': sr.get((l.get('applied_to') or {}).get('service_router_id'), {}).get('ha', '?'), 'size': l.get('size', ''), 'nvs': len(l['virtual_server_id']) if isinstance(l.get('virtual_server_id'), list) else 1 if l.get('virtual_server_id') else 0})
        return b

    def _host(self, b):
        ip = b['ip']; h = self.ssh('host', ip); b.update(id='host:' + b['node'], kind='host'); flt, vm, vms = {}, None, {}
        for line in h.run('summarize-dvfilter').splitlines():
            m = re.match(r'world \d+ vmm\d+:(.*?) vcUuid', line)
            if m: vm = m.group(1)
            elif line.startswith('world '): vm = None
            m = re.search(r'name: (nic-\d+-(eth\d+)-vmware-sfw\.\d+)', line)
            if m and vm: flt[(vm, m.group(2))] = m.group(1)
        for line in h.run('net-stats -l').splitlines()[1:]:
            f = line.split(None, 5)
            if len(f) < 6 or not f[0].isdigit() or not NAME.match(f[5].strip()): continue
            c = f[5].strip(); x = {'host': ip, 'mac': f[4], 'port': f[0], 'portset': f[3], 'host_name': b['name']}
            if f[1] == '4': b['children'].append(dict(x, id='vmnic:%s:%s' % (b['node'], c), kind='vmnic', name=c))
            elif f[1] == '3': b['children'].append(dict(x, id='vmk:%s:%s' % (b['node'], c), kind='vmk', name=c))
            elif f[1] == '5':
                v, _, nic = c.rpartition('.') if re.search(r'\.eth\d+$', c) else (c, '', 'eth0')
                g = vms.setdefault(v, {'id': 'vm:%s:%s' % (b['node'], v), 'kind': 'vm', 'name': v, 'children': []})
                g['children'].append(dict(x, id='vnic:%s:%s' % (b['node'], f[0]), kind='vnic', name=nic, vm=v, filter=flt.get((v, nic), '')))
        b['children'].sort(key=lambda z: z['name']); b['children'] += sorted(vms.values(), key=lambda z: z['name'])
        return b

    def dpcores(self, ip):
        """마지막으로 읽은 Datapath 코어 사용률 {코어: %}과 읽은 시각. sample이 10초에 한 번만 새로 읽으므로 점검은 이 값을 쓴다"""
        pc = self.perf.get(ip)
        if not pc: return {}, None
        return {str(q['core']): num(q['usage']) for q in next((w['CpuStats'] for w in js(pc[1]) if 'CpuStats' in w), []) if re.match(r'\d', str(q.get('usage')))}, pc[0]

    # ── 실시간 값: 누적 카운터는 그대로 돌려주고 초당 값은 호출한 쪽에서 계산
    def sample(self, x):
        k, g, c = x['kind'], {}, {}       # g=현재값, c=누적값
        if k in ('vm', 'host') and x.get('mo'): return self.vcsample(x), c
        if k == 'mgr':
            s = self.nsx.get('/api/v1/cluster/nodes/%s/status' % x['node']).get('system_status') or {}
            g['CPU load (1 min)/core %'] = round(100 * s['load_average'][0] / s['cpu_cores'], 1) if s.get('cpu_cores') else 0
            g['Memory used %'] = round(100 * s['mem_used'] / s['mem_total'], 1) if s.get('mem_total') else 0
            for f in s.get('file_systems', []):
                if f.get('total') and f.get('mount', '').startswith('/') and f['total'] > 1 << 20 and f.get('type') not in ('tmpfs', 'devtmpfs') and not f['mount'].startswith(('/run', '/dev')): g['Disk %s %%' % f['mount']] = round(100 * f['used'] / f['total'], 1)
        elif k == 'edge':
            # cpu stats와 NSX API의 코어 값은 약 1분 늦게 바뀌므로 쓰지 않는다(실측). Datapath는 perfstats, 나머지는 /proc/stat 차이
            pc = self.perf.get(x['ip'], (0, '')); live = lambda c: self.cli2(x['ip'], c)
            # 코어 값은 앞 조회부터 지금까지의 평균(조회 명령이 도는 1초만 재면 그 명령의 부하가 100%로 보인다)
            P, mem, old = None, {}, self.stat.get(x['ip'])
            if self.can('edgeroot', x['ip']):
                try:
                    fresh = old and 1 < time.time() - old[0] < 60
                    o = self.ssh('edgeroot', x['ip']).run(('' if fresh else 'grep "^cpu[0-9]" /proc/stat; sleep 1; echo @; ') + 'grep "^cpu[0-9]" /proc/stat; grep -E "^Mem(Total|Available)" /proc/meminfo')
                    H = [{m[0]: list(map(int, m[1].split()[:8])) for m in re.findall(r'^cpu(\d+)\s+(.*)$', h, re.M)} for h in o.split('@')]
                    P = [old[1] if fresh else H[0], H[-1]]; mem = dict(re.findall(r'Mem(Total|Available):\s+(\d+)', o))
                    if not old or time.time() - old[0] > 1: self.stat[x['ip']] = (time.time(), H[-1])
                except Exception: P = None      # root 접속이 안 되면 이 항목만 빠진다
            f = self.pool.submit(live, 'get firewall interfaces | json')
            dp = set()
            fresh_dp = time.time() - pc[0] > 9.5
            if fresh_dp: pc = self.perf[x['ip']] = (time.time(), live('get dataplane perfstats 1'))      # Edge 서비스 코어를 많이 써서 10초에 한 번만
            for q in next((w['CpuStats'] for w in js(pc[1]) if 'CpuStats' in w), []):
                if not re.match(r'\d', str(q.get('usage'))): continue
                dp.add(str(q['core']))
                if fresh_dp: g['DPDK core %s %%' % q['core']] = num(q['usage']); g['DPDK core %s slowpath pps' % q['core']] = num(q.get('slowpath'))      # 새로 읽은 회차에만 기록(같은 값을 다시 찍지 않는다)
            for k in P[0] if P else ():
                d = [m - n for m, n in zip(P[1].get(k, []), P[0][k])]
                if k not in dp and sum(d): g['Service core %s %%' % k] = round(100 * (1 - (d[3] + d[4]) / sum(d)), 1)
            if mem.get('Total') and mem.get('Available'): g['Memory used %'] = round(100 * (1 - int(mem['Available']) / int(mem['Total'])), 1)
            for p in x['children']:
                if p['kind'] != 'pport': continue
                st, n = js(live('get physical-port %s stats | json' % p['lif'])), p['lif']; q = st.get('queues') or []
                c['b:%s Rx Mbps' % n] = sum(w.get('rx_bytes', 0) for w in q); c['b:%s Tx Mbps' % n] = sum(w.get('tx_bytes', 0) for w in q)
                c['r:%s Rx pps' % n] = sum(w.get('rx_packets', 0) for w in q); c['r:%s Tx pps' % n] = sum(w.get('tx_packets', 0) for w in q)
                c['r:%s Drop pps' % n] = sum(w.get('rx_errors', 0) + w.get('tx_drops', 0) for w in q) + num(st.get('rx_misses', 0)) + num(st.get('rx_nombufs', 0))
            for i in js(f.result()):
                n = i.get('parent-name', '')         # 연결 수는 라우터 단위 값이 인터페이스마다 반복된다
                g['GFW connections %s' % n] = max(g.get('GFW connections %s' % n, 0), num(i.get('connection-count')))
                g['GFW half-open %s' % n] = max(g.get('GFW half-open %s' % n, 0), num(i.get('TCP Half Opened Active/Max')))
        elif k == 'host':      # vCenter가 없을 때. hostd를 거치지 않는 커널 통계만 읽어 호스트에 로그인 기록이 남지 않는다
            if x.get('nossh'): raise RuntimeError(x['nossh'])
            nic = [n['name'] for n in x['children'] if n['kind'] == 'vmnic']
            o = self.ssh('host', x['ip']).run("for p in $(vsish -e ls /sched/pcpus/); do vsish -e cat /sched/pcpus/${p}stats | grep -E '^ *(idle-time|elapsed-time)'; done; vsish -e cat /memory/comprehensive; " + '; '.join('echo @%s; vsish -e cat /net/pNics/%s/stats' % (n, n) for n in nic))
            h, _, ns = o.partition('@'); s = lambda k: sum(map(int, re.findall(k + r':(\d+)', h))); el, idl = s('elapsed-time'), s('idle-time'); old = self.stat.get(('h', x['ip']))
            if old and el > old[0]: g['CPU used %'] = round(max(0, 100 * (1 - (idl - old[1]) / (el - old[0]))), 1)
            self.stat[('h', x['ip'])] = (el, idl); t, fr = re.search(r'Physical memory estimate:(\d+)', h), re.search(r'Free:(\d+)', h)
            if t and fr: g['Memory used %'] = round(100 - 100 * int(fr.group(1)) / int(t.group(1)), 1)
            f = lambda n: sum(map(int, re.findall(n + r':(\d+)', ns)))
            c = {'rx_bytes': f('Rx Bytes'), 'tx_bytes': f('Tx Bytes'), 'rx_packets': f('Rx Packets'), 'tx_packets': f('Tx Packets'), 'd:Rx drops': f('Rx Dropped') + f('Rx Missed Errors'), 'd:Tx drops': f('Tx Dropped')}
        elif k == 'pport':
            p = js(self.cli(x['edge'], 'get physical-port %s stats verbose | json' % x['lif']))
            for q in p.get('queues', []):
                for z in ('rx_bytes', 'rx_packets', 'tx_bytes', 'tx_packets'): c[z] = c.get(z, 0) + q.get(z, 0)
                c['drop'] = c.get('drop', 0) + q.get('rx_errors', 0) + q.get('tx_drops', 0)
            for z in ('rx_misses', 'rx_nombufs'): c['drop'] = c.get('drop', 0) + num(p.get(z, 0))
        elif k == 'lif':
            for p in (js(self.cli(x['edge'], 'get logical-router interface %s stats | json' % x['lif'])),):
                if True:
                    if p.get('ifuuid') == x['lif']:
                        for z, n in p['stats'].items():
                            if z in ('rx_bytes', 'tx_bytes'): c[z] = n
                            elif z in ('rx_pkts', 'tx_pkts', 'rx_packets', 'tx_packets'): c[z[:2] + '_packets'] = n
                            elif 'drop' in z: c['d:' + z] = n; 
        elif k == 'lb':
            for b in self.cli(x['edge'], 'get load-balancer %s virtual-servers stats' % x['lb']).split('Virtual Server\n')[1:]:
                n = re.search(r'Display-Name\s*:\s*(.*\S)', b); n = n.group(1) if n else '?'
                s = re.search(r'\(Cur, Max, Total, Rate\)\s*:\s*\((\d+), (\d+), (\d+), (\d+)\)', b)
                if s: g[n + ' Current sessions'] = int(s.group(1)); c['r:' + n + ' CPS'] = int(s.group(3))
                h = re.search(r'HTTP Requests.*?\(Total, Rate\)\s*:\s*\((\d+)', b, re.S)
                if h: c['r:' + n + ' RPS'] = int(h.group(1))
                m = re.search(r'Packets\s*:\s*\n\s*\(In, Out\)\s*:\s*\((\d+), (\d+)\)', b)
                if m: c['r:' + n + ' Rx pps'] = int(m.group(1)); c['r:' + n + ' Tx pps'] = int(m.group(2))
                m = re.search(r'Bytes\s*:\s*\n\s*\(In, (?:Out|In-Rate)\)\s*:\s*\((\d+), (\d+)\)(?:\s*\n\s*\(Out, Out-Rate\)\s*:\s*\((\d+))?', b)
                if m: c['b:' + n + ' Rx Mbps'] = int(m.group(1)); c['b:' + n + ' Tx Mbps'] = int(m.group(3) or m.group(2))
            nv = sum(1 for z in g if z.endswith(' Current sessions'))
            if nv > 1:      # VS가 여럿이면 합계를 함께 낸다. 차트는 합계와 상위 값만 그린다
                g['Total Current sessions'] = sum(v for z, v in g.items() if z.endswith(' Current sessions'))
                for suf in (' CPS', ' RPS', ' Rx pps', ' Tx pps', ' Rx Mbps', ' Tx Mbps'):
                    for pre in ('r:', 'b:'):
                        vs = [v for z, v in c.items() if z.startswith(pre) and z.endswith(suf)]
                        if vs: c[pre + 'Total' + suf] = sum(vs)
        elif k == 'vmnic':
            o = self.ssh('host', x['host']).run('vsish -e cat /net/pNics/%s/stats' % x['name']); f = lambda n: int((re.search(n + r':(\d+)', o) or [0, 0])[1])
            c = {'rx_bytes': f('Rx Bytes'), 'tx_bytes': f('Tx Bytes'), 'rx_packets': f('Rx Packets'), 'tx_packets': f('Tx Packets'), 'd:Rx drops': f('Rx Dropped') + f('Rx Missed Errors'), 'd:Tx drops': f('Tx Dropped'), 'd:Errors': f('Rx Errors') + f('Tx Errors')}
        elif k in ('vnic', 'vmk'):
            p = '/net/portsets/%s/ports/%s/' % (x['portset'], x['port'])
            o = self.ssh('host', x['host']).run('vsish -e cat %sclientStats; vsish -e cat %sstats; vsish -e cat %svmxnet3/rxSummary 2>/dev/null' % (p, p, p)); f = lambda n: int((re.search(r'\b' + n + r':(\d+)', o) or [0, 0])[1])
            # 스위치 포트 기준 Tx = VM이 보낸 것
            c = {'rx_bytes': f('bytesRxOK'), 'tx_bytes': f('bytesTxOK'), 'rx_packets': f('pktsRxOK'), 'tx_packets': f('pktsTxOK'), 'd:Rx drops': f('droppedRx'), 'd:Tx drops': f('droppedTx'), 'd:vmxnet3 buffer shortage': f('running out of buffers'), 'd:1st ring full': f('of times the 1st ring is full')}
        else: raise RuntimeError('This object has no live values')
        return g, c

    def sessions(self, x):
        if x['kind'] == 'lif':
            out = []
            for i in js(self.cli(x['edge'], 'get firewall %s connection | json' % x['lif'], timeout=90)):
                if isinstance(i, dict) and i.get('from'): out.append({'proto': i.get('proto', ''), 'src': i['from'], 'dst': i.get('to', ''), 'dir': i.get('dir', '').replace('dir ', ''), 'state': i.get('state', ''), 'rule': i.get('frid', ''), 'nat': ' '.join(filter(None, [i.get('gw'), i.get('gw2')]))})
            return out
        if x['kind'] == 'vnic' and x.get('filter'):
            out = []
            for l in self.ssh('host', x['host']).run('vsipioctl getflows -f %s' % x['filter'], timeout=60).splitlines():
                m = re.match(r'\S+ (Active|Inactive) (\S+) \S+ (IN|OUT) (\d+)\*?\s+\d+ \d+ (?:\([^)]*\) )?(\S+) -> (\S+)(?: \d+)?\s*(\S+:\S+)?', l)      # 방향 다음 숫자가 룰 ID다(목적지 뒤 숫자 아님). ICMP · IPv6 줄은 상태 괄호가 없다
                if m:
                    cl = lambda s: re.sub(r':[^()]*\((\d+)\)', r':\1', s); rt = re.search(r'rtt (\d+) retrans (\S+)', l)
                    out.append({'proto': m.group(2), 'dir': m.group(3).lower(), 'src': cl(m.group(5)), 'dst': cl(m.group(6)), 'rule': m.group(4) if m.group(4) != '0' else '', 'state': m.group(7) or '', 'nat': '', 'rtt': rt.group(1) if rt else '', 'retrans': rt.group(2) if rt else '', 'raw': l})
            return out
        raise RuntimeError('Sessions are available on Edge interfaces (GFW) and VM vNICs (DFW)')
