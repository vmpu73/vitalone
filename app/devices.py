"""NSX API와 장비 SSH. 실행하는 명령은 전부 이 파일에 고정되어 있고, 인자는 검증한 값만 들어간다."""
import base64, collections, concurrent.futures as cf, hashlib, json, re, threading, time
import paramiko, requests, urllib3
from esxtop import Esxtop
urllib3.disable_warnings()
UUID = re.compile(r'^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$')
NAME = re.compile(r'^[A-Za-z0-9_.()@ -]{1,90}$')


AUTH = collections.defaultdict(threading.Lock)      # 같은 장비에 동시에 로그인하면 인증이 실패할 수 있어 한 번에 하나씩


class SSH:
    """장비 하나에 연결 하나를 유지하고 채널만 새로 연다."""
    def __init__(self, store, host, user, pw):
        self.store, self.host, self.user, self.pw = store, host, user, pw
        self.sh, self.prompt, self.shlock = None, None, threading.RLock()
        self.t, self.lock, self.bad_until, self.err = None, threading.Lock(), 0, ''
        self.slots = threading.BoundedSemaphore(2)      # Edge는 동시 채널이 많으면 거절한다

    def transport(self):
        with self.lock, AUTH[self.host]:
            if self.t and self.t.is_active():
                return self.t
            if time.time() < self.bad_until:          # 인증 실패 반복으로 장비 계정이 잠기지 않게
                raise RuntimeError('SSH 재시도 대기 중: ' + self.err)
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
                raise RuntimeError('SSH 실패: ' + self.err)

    def channel(self):
        for n in range(8):
            try: return self.transport().open_session(timeout=10)
            except paramiko.ChannelException:
                if n == 7: raise RuntimeError('%s가 SSH 채널을 더 열어 주지 않습니다' % self.host)
                time.sleep(.3 * (n + 1))

    def run(self, cmd, timeout=40):
        with self.slots:
            ch = self.channel()
            try:
                ch.settimeout(timeout); ch.set_combine_stderr(True); ch.exec_command(cmd); out = b''; end = time.time() + timeout
                while True:
                    d = ch.recv(65536)
                    if not d: break
                    out += d
                    if len(out) > 32 << 20 or time.time() > end: raise RuntimeError('명령 출력이 너무 크거나 시간이 초과됨')
                return out.decode(errors='replace')
            finally:
                ch.close()

    def cli(self, cmd, timeout=60):
        """NSX CLI 세션 하나를 열어 두고 명령만 이어 보낸다. 명령마다 새로 띄우면 Edge 서비스 코어를 많이 쓴다(실측)."""
        with self.shlock:
            for n in (0, 1):
                try:
                    if not self.sh or self.sh.closed or not self.t or not self.t.is_active():
                        self.sh = self.channel(); self.sh.get_pty('vt100', 1000, 20000); self.sh.invoke_shell(); self.prompt = None; o = self._read(25); self.prompt = o.rstrip('\n').split('\n')[-1].strip()
                        if not re.match(r'^[\w.-]+[>#]$', self.prompt): raise RuntimeError('%s: NSX CLI 프롬프트가 아닙니다' % self.host)
                    self.sh.send(cmd + '\n'); o = self._read(timeout)
                    return o.split('\n', 1)[-1].rsplit(self.prompt, 1)[0]
                except Exception as e:
                    if self.sh: self.sh.close()
                    self.sh = None
                    if n or isinstance(e, TimeoutError) or 'SSH' in str(e): raise RuntimeError('%s: %s' % (self.host, str(e) or '응답 시간 초과 — ' + cmd))

    def _read(self, timeout):
        b, end = b'', time.time() + timeout; self.sh.settimeout(5)
        while True:
            try: d = self.sh.recv(1 << 17)
            except TimeoutError: d = None
            if d == b'': raise RuntimeError('연결이 끊김')
            if d:
                b += d; tail = re.sub(r'\x1b\[[0-9;?]*[a-zA-Z]|\r', '', b[-400:].decode(errors='replace')).split('\n')[-1].strip()
                if tail == self.prompt if self.prompt else re.match(r'^[\w.-]+[>#]$', tail): break
            if time.time() > end or len(b) > 64 << 20: raise TimeoutError('응답 시간 초과')
        return re.sub(r'\x1b\[[0-9;?]*[a-zA-Z]|\r', '', b.decode(errors='replace'))

    def close(self):
        if self.t: self.t.close()


def js(t):
    i = min([x for x in (t.find('['), t.find('{')) if x >= 0] or [-1])
    if i < 0: raise RuntimeError('JSON 출력 아님: ' + t.strip()[:160])
    return json.JSONDecoder().raw_decode(t[i:])[0]


def num(v):
    m = re.match(r'\s*(-?[0-9.]+)', str(v)); return float(m.group(1)) if m else 0.0


class NSX:
    def __init__(self, c):
        self.b, self.auth, self.verify = 'https://' + c['manager'], (c['nsx_user'], c['nsx_pw']), bool(c.get('verify'))
        self.s = threading.local(); self.bad = 0

    def get(self, p, **kw):
        if time.time() < self.bad: raise RuntimeError('NSX 인증 실패 후 재시도 대기 중')
        if not hasattr(self.s, 's'): self.s.s = requests.Session(); self.s.s.auth = self.auth; self.s.s.verify = self.verify
        r = self.s.s.get(self.b + p, timeout=25, **kw)
        if r.status_code in (401, 403): self.bad = time.time() + 300
        if r.status_code != 200: raise RuntimeError('NSX API %s %s' % (r.status_code, p.split('?')[0]))
        return r.json()

    def req(self, m, p, **kw):
        r = requests.request(m, self.b + p, auth=self.auth, verify=self.verify, timeout=25, **kw)
        if r.status_code not in (200, 201): raise RuntimeError('NSX API %s %s %s' % (r.status_code, p, r.text[:200]))

    def all(self, p):
        out, cur = [], ''
        while True:
            j = self.get(p + ('&' if '?' in p else '?') + 'page_size=500' + ('&cursor=' + cur if cur else '')); out += j.get('results', []); cur = j.get('cursor', '')
            if not cur: return out


class Fabric:
    """대상 트리와 장비 연결."""
    def __init__(self, store, c):
        self.store, self.c, self.nsx = store, c, NSX(c)
        self.conns, self.lock, self.tree_, self.idx = {}, threading.Lock(), None, {}
        self.pool, self.tops, self.perf = cf.ThreadPoolExecutor(16), {}, {}
        self.stat = {}

    def ssh(self, kind, ip):
        with self.lock:
            if (kind, ip) not in self.conns:
                u, p = {'edge': (self.c['edge_user'], self.c['edge_pw']), 'edge2': (self.c['edge_user'], self.c['edge_pw']), 'edgeroot': ('root', self.c.get('edge_root_pw', '')), 'host': ('root', self.c.get('host_pw', ''))}[kind]
                for l in (self.c.get('overrides') or '').splitlines():      # 종류 IP 암호 — 장비마다 암호가 다를 때
                    w = l.split(None, 2)
                    if len(w) == 3 and w[1] == ip and w[0] == {'edge2': 'edge'}.get(kind, kind): p = w[2]
                if not p: raise RuntimeError('%s 암호가 설정되지 않았습니다' % kind)
                self.conns[(kind, ip)] = SSH(self.store, ip, u, p)
            return self.conns[(kind, ip)]

    def fresh(self, kind, ip):
        a = self.ssh(kind, ip); return SSH(self.store, a.host, a.user, a.pw)

    def cli(self, ip, cmd, **k): return self.ssh('edge', ip).cli(cmd, **k)

    def close(self):
        for t in self.tops.values(): t.stop = True
        for s in self.conns.values(): s.close()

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
            if not t or t.stop: t = self.tops[h['id']] = Esxtop(SSH(self.store, h['ip'], 'root', self.c.get('host_pw', '')))
            return t

    def build(self):
        ver = self.nsx.get('/api/v1/node')
        tn = self.nsx.all('/api/v1/transport-nodes')
        mgr = [{'id': 'mgr:' + n['id'], 'kind': 'mgr', 'name': n.get('display_name'), 'node': n['id']} for n in self.nsx.all('/api/v1/cluster/nodes')
               if n.get('manager_role')]
        def one(n):
            d = n.get('node_deployment_info') or {}; ip = (d.get('ip_addresses') or [''])[0]
            base = {'name': n['display_name'], 'ip': ip, 'node': n['id'], 'children': []}
            try:
                return self._edge(base) if d.get('resource_type') == 'EdgeNode' else self._host(base) if d.get('resource_type') == 'HostNode' else None
            except Exception as e:
                base.update(id='x:' + n['id'], kind='edge' if d.get('resource_type') == 'EdgeNode' else 'host', error=str(e)); return base
        nodes = [x for x in self.pool.map(one, tn) if x]
        self.tree_ = {'version': ver.get('product_version'), 'manager': self.c['manager'], 'mgr': mgr, 'edges': [x for x in nodes if x['kind'] == 'edge'], 'hosts': [x for x in nodes if x['kind'] == 'host'], 't': time.time()}
        idx = {}
        def walk(x):
            idx[x['id']] = x
            for y in x.get('children', []): walk(y)
        for x in mgr + nodes: walk(x)
        self.idx = idx
        return self.tree_

    def _edge(self, b):
        ip = b['ip']; b.update(id='edge:' + b['node'], kind='edge')
        m = re.search(r'Version\s+([0-9.]+)', self.cli(ip, 'get version')); b['version'] = m.group(1) if m else '?'
        for p in js(self.cli(ip, 'get physical-ports | json')):
            if NAME.match(p.get('name', '')): b['children'].append({'id': 'pport:%s:%s' % (b['node'], p['name']), 'kind': 'pport', 'name': p['name'], 'edge': ip, 'lif': p['name'], 'ver': b['version']})
        fw = {f['ifuuid'] for f in js(self.cli(ip, 'get firewall interfaces | json'))}
        for sr in re.findall(r'^([0-9a-f-]{36})\s+\d+\s+\d+\s+(\S+)\s+(SERVICE_ROUTER\S+)', self.cli(ip, 'get logical-routers'), re.M):
            m = re.search(r'^\s*state\s*:\s*(\S+)', self.cli(ip, 'get logical-router %s high-availability status' % sr[0]), re.M)
            r = {'id': 'sr:%s:%s' % (b['node'], sr[0]), 'kind': 'sr', 'name': sr[1], 'rtype': 'T0' if 'TIER0' in sr[2] else 'T1', 'sr': sr[0], 'edge': ip, 'ha': m.group(1) if m else '?', 'children': []}
            for k, v in js(self.cli(ip, 'get logical-router %s interfaces | json' % sr[0])).items():
                for p in v.get('ports', []):
                    if p.get('ptype') in ('cpu', 'blackhole', 'loopback') or not p.get('name') or not UUID.match(p.get('ifuuid', '')): continue
                    r['children'].append({'id': 'lif:%s:%s' % (b['node'], p['ifuuid']), 'kind': 'lif', 'name': p['name'], 'ptype': p['ptype'], 'router': v.get('name', k), 'ip': (p.get('ipns') or p.get('ips') or [''])[0] if isinstance(p.get('ipns') or p.get('ips') or [''], list) else '',
                                          'edge': ip, 'lif': p['ifuuid'], 'sr': sr[0], 'ha': r['ha'], 'gfw': p['ifuuid'] in fw, 'ver': b['version'], 'edge_name': b['name']})
            b['children'].append(r)
        seen = re.split(r'(?m)^Load Balancer\s*$', self.cli(ip, 'get load-balancers'))
        for blk in seen:
            u = re.search(r'^UUID\s*:\s*([0-9a-f-]{36})', blk, re.M); n = re.search(r'Display Name\s*:\s*(.*\S)', blk)
            if u and UUID.match(u.group(1)):
                srid = re.search(r'Service Router Id\s*:\s*(\S+)', blk); ha = next((x['ha'] for x in b['children'] if x['kind'] == 'sr' and srid and x['id'].endswith(srid.group(1))), '?')
                b['children'].append({'id': 'lb:%s:%s' % (b['node'], u.group(1)), 'kind': 'lb', 'name': n.group(1) if n else u.group(1), 'edge': ip, 'lb': u.group(1), 'ha': ha})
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

    # ── 실시간 값: 누적 카운터는 그대로 돌려주고 초당 값은 호출한 쪽에서 계산
    def sample(self, x):
        k, g, c = x['kind'], {}, {}       # g=현재값, c=누적값
        if k == 'mgr':
            s = self.nsx.get('/api/v1/cluster/nodes/%s/status' % x['node']).get('system_status') or {}
            g['CPU load(1분)/코어 %'] = round(100 * s['load_average'][0] / s['cpu_cores'], 1) if s.get('cpu_cores') else 0
            g['메모리 사용 %'] = round(100 * s['mem_used'] / s['mem_total'], 1) if s.get('mem_total') else 0
            for f in s.get('file_systems', []):
                if f.get('total') and f.get('mount', '').startswith('/') and f['total'] > 1 << 20: g['디스크 %s %%' % f['mount']] = round(100 * f['used'] / f['total'], 1)
        elif k == 'edge':
            # cpu stats와 NSX API의 코어 값은 약 1분 늦게 바뀌므로 쓰지 않는다(실측). Datapath는 perfstats, 나머지는 /proc/stat 차이
            pc = self.perf.get(x['ip'], (0, '')); live = self.ssh('edge2', x['ip'])
            # 코어 값은 앞 조회부터 지금까지의 평균(조회 명령이 도는 1초만 재면 그 명령의 부하가 100%로 보인다)
            P, mem, old = None, {}, self.stat.get(x['ip'])
            if self.c.get('edge_root_pw'):
                try:
                    fresh = old and 1 < time.time() - old[0] < 60
                    o = self.ssh('edgeroot', x['ip']).run(('' if fresh else 'grep "^cpu[0-9]" /proc/stat; sleep 1; echo @; ') + 'grep "^cpu[0-9]" /proc/stat; grep -E "^Mem(Total|Available)" /proc/meminfo')
                    H = [{m[0]: list(map(int, m[1].split()[:8])) for m in re.findall(r'^cpu(\d+)\s+(.*)$', h, re.M)} for h in o.split('@')]
                    P = [old[1] if fresh else H[0], H[-1]]; mem = dict(re.findall(r'Mem(Total|Available):\s+(\d+)', o))
                    if not old or time.time() - old[0] > 1: self.stat[x['ip']] = (time.time(), H[-1])
                except Exception: P = None      # root 접속이 안 되면 이 항목만 빠진다
            f = self.pool.submit(live.cli, 'get firewall interfaces | json')
            dp = set()
            if time.time() - pc[0] > 9.5: pc = self.perf[x['ip']] = (time.time(), live.cli('get dataplane perfstats 1'))      # Edge 서비스 코어를 많이 써서 10초에 한 번만
            for q in next((w['CpuStats'] for w in js(pc[1]) if 'CpuStats' in w), []):
                if not re.match(r'\d', str(q.get('usage'))): continue
                dp.add(str(q['core'])); g['코어 %s %%' % q['core']] = num(q['usage']); g['slowpath 코어 %s pps' % q['core']] = num(q.get('slowpath'))
            for k in P[0] if P else ():
                d = [m - n for m, n in zip(P[1].get(k, []), P[0][k])]
                if k not in dp and sum(d): g['서비스 코어 %s %%' % k] = round(100 * (1 - (d[3] + d[4]) / sum(d)), 1)
            if mem.get('Total') and mem.get('Available'): g['메모리 사용 %'] = round(100 * (1 - int(mem['Available']) / int(mem['Total'])), 1)
            for p in x['children']:
                if p['kind'] != 'pport': continue
                st, n = js(live.cli('get physical-port %s stats | json' % p['lif'])), p['lif']; q = st.get('queues') or []
                c['b:%s 수신 Mbps' % n] = sum(w.get('rx_bytes', 0) for w in q); c['b:%s 송신 Mbps' % n] = sum(w.get('tx_bytes', 0) for w in q)
                c['r:%s 수신 pps' % n] = sum(w.get('rx_packets', 0) for w in q); c['r:%s 송신 pps' % n] = sum(w.get('tx_packets', 0) for w in q)
                c['r:%s 드롭 pps' % n] = sum(w.get('rx_errors', 0) + w.get('tx_drops', 0) for w in q) + num(st.get('rx_misses', 0)) + num(st.get('rx_nombufs', 0))
            for i in js(f.result()):
                n = i.get('parent-name', '')         # 연결 수는 라우터 단위 값이 인터페이스마다 반복된다
                g['GFW 연결 %s' % n] = max(g.get('GFW 연결 %s' % n, 0), num(i.get('connection-count')))
                g['GFW half-open %s' % n] = max(g.get('GFW half-open %s' % n, 0), num(i.get('TCP Half Opened Active/Max')))
        elif k == 'pport':
            p = js(self.cli(x['edge'], 'get physical-port %s stats verbose | json' % x['lif']))
            for q in p.get('queues', []):
                for z in ('rx_bytes', 'rx_packets', 'tx_bytes', 'tx_packets'): c[z] = c.get(z, 0) + q.get(z, 0)
                c['drop'] = c.get('drop', 0) + q.get('rx_errors', 0) + q.get('tx_drops', 0)
            for z in ('rx_misses', 'rx_nombufs'): c['drop'] = c.get('drop', 0) + num(p.get(z, 0))
        elif k == 'lif':
            for v in js(self.cli(x['edge'], 'get logical-router %s interfaces | json' % x['sr'])).values():
                for p in v.get('ports', []):
                    if p.get('ifuuid') == x['lif']:
                        for z, n in p['stats'].items():
                            if z in ('rx_bytes', 'tx_bytes'): c[z] = n
                            elif z in ('rx_pkts', 'tx_pkts', 'rx_packets', 'tx_packets'): c[z[:2] + '_packets'] = n
                            elif 'drop' in z: c['d:' + z] = n; 
        elif k == 'lb':
            for b in self.cli(x['edge'], 'get load-balancer %s virtual-servers stats' % x['lb']).split('Virtual Server\n')[1:]:
                n = re.search(r'Display-Name\s*:\s*(.*\S)', b); n = n.group(1) if n else '?'
                s = re.search(r'\(Cur, Max, Total, Rate\)\s*:\s*\((\d+), (\d+), (\d+), (\d+)\)', b)
                if s: g[n + ' 현재 세션'] = int(s.group(1)); c['r:' + n + ' CPS'] = int(s.group(3))
                h = re.search(r'HTTP Requests.*?\(Total, Rate\)\s*:\s*\((\d+)', b, re.S)
                if h: c['r:' + n + ' RPS'] = int(h.group(1))
                m = re.search(r'Packets\s*:\s*\n\s*\(In, Out\)\s*:\s*\((\d+), (\d+)\)', b)
                if m: c['r:' + n + ' 수신 pps'] = int(m.group(1)); c['r:' + n + ' 송신 pps'] = int(m.group(2))
                m = re.search(r'Bytes\s*:\s*\n\s*\(In, (?:Out|In-Rate)\)\s*:\s*\((\d+), (\d+)\)(?:\s*\n\s*\(Out, Out-Rate\)\s*:\s*\((\d+))?', b)
                if m: c['b:' + n + ' 수신 Mbps'] = int(m.group(1)); c['b:' + n + ' 송신 Mbps'] = int(m.group(3) or m.group(2))
        elif k == 'vmnic':
            o = self.ssh('host', x['host']).run('vsish -e cat /net/pNics/%s/stats' % x['name']); f = lambda n: int((re.search(n + r':(\d+)', o) or [0, 0])[1])
            c = {'rx_bytes': f('Rx Bytes'), 'tx_bytes': f('Tx Bytes'), 'rx_packets': f('Rx Packets'), 'tx_packets': f('Tx Packets'), 'd:수신 드롭': f('Rx Dropped') + f('Rx Missed Errors'), 'd:송신 드롭': f('Tx Dropped'), 'd:오류': f('Rx Errors') + f('Tx Errors')}
        elif k in ('vnic', 'vmk'):
            p = '/net/portsets/%s/ports/%s/' % (x['portset'], x['port'])
            o = self.ssh('host', x['host']).run('vsish -e cat %sclientStats; vsish -e cat %sstats; vsish -e cat %svmxnet3/rxSummary 2>/dev/null' % (p, p, p)); f = lambda n: int((re.search(r'\b' + n + r':(\d+)', o) or [0, 0])[1])
            # 스위치 포트 기준 Tx = VM이 보낸 것
            c = {'rx_bytes': f('bytesRxOK'), 'tx_bytes': f('bytesTxOK'), 'rx_packets': f('pktsRxOK'), 'tx_packets': f('pktsTxOK'), 'd:수신 드롭': f('droppedRx'), 'd:송신 드롭': f('droppedTx'), 'd:vmxnet3 버퍼 부족': f('running out of buffers'), 'd:1st ring full': f('of times the 1st ring is full')}
        else: raise RuntimeError('이 대상은 실시간 값이 없습니다')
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
                m = re.match(r'\S+ (Active|Inactive) (\S+) \S+ (IN|OUT) .*?\([^)]*\) (\S+) -> (\S+) (\d+)\s*(\S+:\S+)?', l)
                if m:
                    cl = lambda s: re.sub(r':[^()]*\((\d+)\)', r':\1', s); rt = re.search(r'rtt (\d+) retrans (\S+)', l)
                    out.append({'proto': m.group(2), 'dir': m.group(3).lower(), 'src': cl(m.group(4)), 'dst': cl(m.group(5)), 'rule': '', 'state': m.group(7) or '', 'nat': '', 'rtt': rt.group(1) if rt else '', 'retrans': rt.group(2) if rt else '', 'raw': l})
            return out
        raise RuntimeError('세션은 Edge 인터페이스(GFW)와 VM vNIC(DFW)에서 조회합니다')
