"""패킷 분석 — tshark(Wireshark 해석 엔진)를 별도 프로세스로 실행한다. 셸을 거치지 않고, 시간과 크기를 제한한다."""
import collections, concurrent.futures as cf, os, re, resource, shutil, subprocess, tempfile, threading, xml.etree.ElementTree as ET
TS = shutil.which('tshark') or next((p for p in ('/usr/bin/tshark', '/Applications/Wireshark.app/Contents/MacOS/tshark') if os.path.exists(p)), None)
MAXROW = 60000
CACHE, LOCK, SLOT, COL = collections.OrderedDict(), threading.Lock(), threading.BoundedSemaphore(3), {}
HOME = tempfile.mkdtemp(prefix='ts-')


def _lim():
    if os.uname().sysname == 'Linux': resource.setrlimit(resource.RLIMIT_AS, (3 << 30, 3 << 30)); resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def run(args, timeout=60, cap=64 << 20):
    if not TS: raise ValueError('This appliance has no packet decoder (tshark). Deploy the new OVA')
    with SLOT, tempfile.TemporaryFile() as o, tempfile.TemporaryFile() as e:
        try: r = subprocess.run([TS] + ([] if args[0] in ('-G', '-v') else ['-n']) + args, stdout=o, stderr=e, stdin=subprocess.DEVNULL, timeout=timeout, preexec_fn=_lim, env={'HOME': HOME, 'PATH': '/usr/bin:/bin', 'LANG': 'C.UTF-8'})
        except subprocess.TimeoutExpired: raise ValueError('The analysis did not finish within %d seconds. Narrow the range with a filter' % timeout)
        e.seek(0); err = e.read(4000).decode(errors='replace'); o.seek(0); t = o.read(cap).decode(errors='replace')
        if r.returncode and not t:
            m = [l for l in err.splitlines() if l.strip() and 'Running as' not in l]; raise ValueError('Filter or file error: ' + (' '.join(m)[:300] or 'Unknown error'))
        return t


def flt(f):
    f = (f or '').strip()
    if len(f) > 1000 or '\n' in f or '\0' in f: raise ValueError('Invalid display filter')
    return ['-Y', f] if f else []


CHA = 'vitalone.challenge_ack'
_CA = {}


def challenge_acks(path):
    """RFC 5961 Challenge ACK 를 찾는다(Wireshark 에 전용 필드가 없어 VitalOne 이 계산).
    같은 연결로 SYN 을 보냈는데 2초 안에 SYN-ACK 가 아닌 ACK(데이터 없음, ack ≠ SYN+1)가 돌아온 경우,
    RST 를 보냈는데 2초 안에 데이터 없는 ACK 가 돌아온 경우 그 ACK 프레임 번호를 돌려준다."""
    k = (path, os.path.getmtime(path))
    if k in _CA: return _CA[k]
    t = run(['-r', path, '-Y', 'tcp', '-T', 'fields', '-E', 'separator=/t', '-E', 'occurrence=f'] + [x for e in ('frame.number', 'frame.time_epoch', 'ip.src', 'ipv6.src', 'ip.dst', 'ipv6.dst', 'tcp.srcport', 'tcp.dstport', 'tcp.flags.syn', 'tcp.flags.ack', 'tcp.flags.reset', 'tcp.seq_raw', 'tcp.ack_raw', 'tcp.len') for x in ('-e', e)], 120, 256 << 20)
    last, out = {}, []
    for l in t.split('\n'):
        r = l.split('\t')
        if len(r) < 14 or not r[0]: continue
        try: n, ts, src, dst, sp, dp = int(r[0]), float(r[1]), r[2] or r[3], r[4] or r[5], r[6], r[7]; syn, ack, rst = r[8] in ('1', 'True'), r[9] in ('1', 'True'), r[10] in ('1', 'True'); seq, an, ln = int(r[11] or 0), int(r[12] or 0), int(r[13] or 0)
        except ValueError: continue
        me, peer = (src, sp, dst, dp), (dst, dp, src, sp)
        p_ = last.pop(peer, None)          # 상대의 첫 응답만 본다
        if p_ and ack and not syn and not rst and ln == 0 and ts - p_[1] <= 2 and (p_[0] == 'rst' or an != (p_[2] + 1) % (1 << 32)): out.append(n)
        if syn and not ack: last[me] = ('syn', ts, seq)
        elif rst: last[me] = ('rst', ts, seq)
        else: last.pop(me, None)
    if len(_CA) > 20: _CA.pop(next(iter(_CA)))
    _CA[k] = out; return out


def xp(path, f):
    """필터 안의 vitalone.challenge_ack 를 그 파일의 프레임 번호 목록으로 바꾼다."""
    if not f or CHA not in f or not path: return f
    L = challenge_acks(path); return f.replace(CHA, '(frame.number in {%s})' % ','.join(map(str, L)) if L else 'frame.number == 0')


def check(path, f): run(['-r', path, '-c', '1'] + flt(xp(path, f)), 15)


def cols():
    with LOCK:
        if not COL:
            g = set(re.findall(r'\t(_ws\.col\.\w+)\t', run(['-G', 'fields'], cap=96 << 20)))
            for k, a in (('src', ('_ws.col.def_src', '_ws.col.Source')), ('dst', ('_ws.col.def_dst', '_ws.col.Destination')), ('proto', ('_ws.col.protocol', '_ws.col.Protocol')), ('info', ('_ws.col.info', '_ws.col.Info'))): COL[k] = next((x for x in a if x in g), a[-1])
        return COL


NAMES = ['no', 'time', 'abs', 'src', 'dst', 'proto', 'len', 'info', 'intf', 'stream', 'ustream', 'bad', 'rst', 'syn', 'sport', 'dport']
KEY = {'no': 0, 'time': 1, 'src': 3, 'dst': 4, 'proto': 5, 'len': 6, 'info': 7}


def color(r):
    p = r[5]
    if r[11]: return 'bad'
    if r[12] in ('1', 'True'): return 'rst'
    if p.startswith('HTTP'): return 'http'
    if r[13] in ('1', 'True'): return 'syn'
    if p.startswith('TCP') or p.startswith('TLS') or p.startswith('SSL'): return 'tcp'
    if p in ('DNS', 'UDP', 'DHCP', 'NTP', 'SYSLOG', 'QUIC'): return 'udp'
    if p.startswith('ICMP'): return 'icmp'
    if p == 'ARP': return 'arp'
    if p in ('BGP', 'OSPF', 'BFD Control', 'STP', 'LLDP', 'LACP', 'VRRP'): return 'rt'
    return ''


def rows(path, f):
    k = (path, os.path.getmtime(path), f)
    with LOCK:
        if k in CACHE: CACHE.move_to_end(k); return CACHE[k]
    c = cols(); a = ['-r', path] + flt(xp(path, f)) + ['-T', 'fields', '-E', 'separator=/t', '-E', 'occurrence=f', '-E', 'quote=n']
    for e in ('frame.number', 'frame.time_relative', 'frame.time_epoch', c['src'], c['dst'], c['proto'], 'frame.len', c['info'], 'frame.interface_id', 'tcp.stream', 'udp.stream', 'tcp.analysis.flags', 'tcp.flags.reset', 'tcp.flags.syn', 'tcp.srcport', 'tcp.dstport'): a += ['-e', e]
    o = []
    for l in run(a, 120, 256 << 20).split('\n'):
        r = l.split('\t')
        if len(r) < 16: continue
        o.append(r[:16] + [color(r)])
        if len(o) >= MAXROW: break
    with LOCK:
        CACHE[k] = o
        while len(CACHE) > 8 or sum(map(len, CACHE.values())) > 4 * MAXROW and len(CACHE) > 1: CACHE.popitem(False)
    return o


def lst(path, q):
    R = mrows(path, q.get('f', '')) if isinstance(path, list) else rows(path, q.get('f', '')); s = q.get('sort', '')
    if s.lstrip('-') in KEY:
        i = KEY[s.lstrip('-')]; num = i in (0, 1, 6); R = sorted(R, key=lambda r: float(r[i] or 0) if num else r[i].lower(), reverse=s.startswith('-'))
    a = max(0, int(q.get('off', 0))); n = min(1000, int(q.get('lim', 300))); at = -1
    if q.get('find'): at = next((i for i, r in enumerate(R) if r[0] == q['find']), -1)
    return {'total': len(R), 'cut': len(R) >= MAXROW, 'off': a, 'rows': R[a:a + n], 'at': at, 'time': [R[0][2], R[-1][2]] if R else []}


def detail(path, no):
    no = int(no)
    if not 1 <= no <= 10_000_000: raise ValueError('Invalid packet number')
    x = ET.fromstring(run(['-r', path, '-c', str(no), '-Y', 'frame.number==%d' % no, '-T', 'pdml'], 90)); p = x.find('packet')
    if p is None: raise ValueError('Packet not found')
    def node(e):
        s = e.get('showname') or e.get('show') or e.get('name') or ''
        return {'t': s, 'n': e.get('name', ''), 'v': e.get('show', ''), 'p': int(e.get('pos') or 0), 's': int(e.get('size') or 0), 'c': [node(c) for c in e if c.get('hide') != 'yes' and (c.get('name') or c.get('show') or len(c))]}
    hx = run(['-r', path, '-c', str(no), '-Y', 'frame.number==%d' % no, '-x', '-P'], 90); b, done = '', False
    for l in hx.splitlines():
        m = re.match(r'^([0-9a-f]{4,8})  ((?:[0-9a-f]{2} ?){1,16})', l)
        if m:
            if int(m.group(1), 16) == 0 and b: break      # 두 번째 자료(재조립)부터는 쓰지 않는다
            b += m.group(2).replace(' ', '')
    return {'tree': [node(e) for e in p if e.tag == 'proto' and e.get('name') != 'geninfo'], 'hex': b}


def table(t):
    out = []
    for l in t.splitlines():
        m = re.match(r'^(\S+)\s+<->\s+(\S+)\s+(\d+)\s+([\d.,]+ ?\w+)\s+(\d+)\s+([\d.,]+ ?\w+)\s+(\d+)\s+([\d.,]+ ?\w+)\s+([\d.]+)\s+([\d.]+)', l)
        if m: out.append([m.group(1), m.group(2), int(m.group(7)), m.group(8), int(m.group(5)), m.group(6), int(m.group(3)), m.group(4), float(m.group(9)), float(m.group(10))])
    return out


def stats(path, k, f, RR=None):
    f = xp(path, (f or '').strip()); flt(f); z = ',' + f if f else ''
    if k in ('tcp', 'udp', 'ip', 'eth'): return {'cols': ['Address A', 'Address B', 'Packets', 'Size', 'A → B packets', 'A → B size', 'B → A packets', 'B → A size', 'Start (s)', 'Duration (s)'], 'rows': table(run(['-r', path, '-q', '-z', 'conv,%s%s' % (k, z)], 90)), 'num': [2, 4, 6, 8, 9]}
    if k == 'ep':
        d = {}
        for r in rows(path, f):
            n = int(r[6] or 0)
            for x, s in ((r[3], 1), (r[4], 0)):
                if re.match(r'^[\d.]+$|^[0-9a-f:]+:[0-9a-f:]+$', x):
                    e = d.setdefault(x, [0] * 6); e[0] += 1; e[1] += n; e[2 if s else 4] += 1; e[3 if s else 5] += n
        o = [[k] + v for k, v in d.items()]
        return {'cols': ['Address', 'Packets', 'Bytes', 'Tx packets', 'Tx bytes', 'Rx packets', 'Rx bytes'], 'rows': o, 'num': [1, 2, 3, 4, 5, 6]}
    if k == 'phs':
        o = []
        for l in run(['-r', path, '-q', '-z', 'io,phs%s' % z], 90).splitlines():
            m = re.match(r'^(\s*)(\S+)\s+frames:(\d+) bytes:(\d+)', l)
            if m: o.append([m.group(1) + m.group(2), int(m.group(3)), int(m.group(4)), len(m.group(1)) // 2])
        return {'phs': o}
    if k == 'expert':
        o, sev = [], ''
        for l in run(['-r', path, '-q', '-z', 'expert%s' % z], 90).splitlines():
            m = re.match(r'^(Errors|Warns|Notes|Chats)', l); sev = m.group(1) if m else sev
            m = re.match(r'^\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+)', l)
            if m: o.append([{'Errors': 'Error', 'Warns': 'Warning', 'Notes': 'Info', 'Chats': 'Chat'}.get(sev, sev), int(m.group(1)), m.group(2), m.group(3), m.group(4)])
        return {'cols': ['Severity', 'Count', 'Group', 'Protocol', 'Details'], 'rows': o, 'num': [1]}
    if k == 'io':
        R = RR or rows(path, f); d, bad = collections.Counter(), collections.Counter(); b = collections.Counter(); w = max([float(r[1] or 0) for r in R] or [1]); st = next(s for s in (.1, .5, 1, 2, 5, 10) if w / s <= 600 or s == 10)
        for r in R:
            t = int(float(r[1] or 0) / st); d[t] += 1; b[t] += int(r[6] or 0); bad[t] += bool(r[11])
        n = int(w / st) + 1; return {'step': st, 'pk': [d[i] for i in range(n)], 'by': [b[i] for i in range(n)], 'bad': [bad[i] for i in range(n)]}
    raise ValueError('Unknown statistic')


def counts(paths, lib, f=''):
    """필터마다 걸리는 패킷 수. 파일을 한 번만 읽는다(장비 조회 없음)."""
    flt(f); L = [q for _, l in lib for _, q, _ in l]; o = [0] * len(L)
    for p in paths:
        k = (p, os.path.getmtime(p), f)
        if k not in CNT:
            a = [0] * len(L)
            if not run(['-r', p, '-c', '1', '-T', 'fields', '-e', 'frame.number'], 30).strip(): CNT[k] = a; continue
            for z in range(0, len(L), 45):
                w = [xp(p, ('(%s) && (%s)' % (f, q)) if f else q) for q in L[z:z + 45]]; t = run(['-r', p, '-q'] + [x for q in w for x in ('-z', 'io,stat,0,' + q)], 120)
                c = [int(b) for b in re.findall(r'\|\s*[\d.]+\s*<>\s*\S+\s*\|\s*(\d+)\s*\|', t)]; h = re.search(r'Col\s+1:\s*(.{1,14})', t); hd = h.group(1).strip().rstrip('|').strip() if h else ''
                # 모든 패킷의 시각이 같으면(1개짜리 캡처) io,stat이 빈 표를 찍는다 → 필터마다 센다
                if not c and re.search(r'Duration:\s*0(\.0+)?\s', t):
                    with cf.ThreadPoolExecutor(3) as ex: a[z:z + len(w)] = list(ex.map(lambda q: len(run(['-r', p, '-Y', q, '-T', 'fields', '-e', 'frame.number'], 30).split()), w))
                    continue
                if len(c) != len(w): raise ValueError('The counts could not be read')
                # tshark는 판에 따라 등록한 반대 순서로 찍는다. 첫 표의 이름으로 방향을 정한다
                if len(w) > 1 and not w[0].startswith(hd): c.reverse()
                a[z:z + len(w)] = c
            if len(CNT) > 20: CNT.pop(next(iter(CNT)))
            CNT[k] = a
        o = [x + y for x, y in zip(o, CNT[k])]
    return {'n': o}


CNT = {}


def follow(path, proto, sid):
    if proto not in ('tcp', 'udp', 'http', 'tls'): raise ValueError('This protocol cannot be followed')
    t = run(['-r', path, '-q', '-z', 'follow,%s,raw,%d' % (proto, int(sid))], 90); a = re.search(r'Node 0: (\S+)', t); b = re.search(r'Node 1: (\S+)', t); o, n = [], 0
    for l in t.splitlines():
        m = re.match(r'^(\t?)([0-9a-f]{2,})$', l)
        if m and n < 400000:
            x = bytes.fromhex(m.group(2)); n += len(x)
            s = x.decode('utf-8', 'replace'); s = ''.join(c if c in '\r\n\t' or c.isprintable() and c != '\ufffd' else '.' for c in s)
            if o and o[-1][0] == (1 if m.group(1) else 0): o[-1][1] += s; o[-1][2] += len(x)
            else: o.append([1 if m.group(1) else 0, s, len(x)])
    snap = 0; short = 0          # 캡처할 때 패킷마다 앞부분만 저장했으면 내용이 잘린다
    if proto in ('tcp', 'udp'):
        for w in (l.split('\t') for l in run(['-r', path, '-Y', '%s.stream eq %d' % (proto, int(sid)), '-T', 'fields', '-e', 'frame.len', '-e', 'frame.cap_len'], 60).splitlines()):
            if len(w) == 2 and w[0].isdigit() and w[1].isdigit() and int(w[1]) < int(w[0]): short += 1; snap = max(snap, int(w[1]))
    return {'a': a.group(1) if a else '', 'b': b.group(1) if b else '', 'seg': o, 'cut': n >= 400000, 'short': short, 'snap': snap, 'enc': bool(n > 200) and sum(z[1].count('.') for z in o) > 0.3 * sum(len(z[1]) for z in o)}


def mrows(files, f):
    """여러 지점을 시간순으로 합친다. 해석은 지점마다 따로 한다 — 한 파일로 합쳐 해석하면 같은 패킷이 재전송으로 잘못 보인다."""
    o = []
    with __import__('concurrent.futures').futures.ThreadPoolExecutor(3) as ex:
        for (n, _), R in zip(files, ex.map(lambda x: rows(x[1], f), files)): o += [r[:8] + [str(n)] + r[9:] for r in R]
    o.sort(key=lambda r: float(r[2] or 0)); t0 = float(o[0][2]) if o else 0
    for r in o: r[1] = '%.6f' % (float(r[2] or 0) - t0)
    return o[:MAXROW]


def mstats(files, names, k, f):
    if k == 'io': return stats(None, k, f, mrows(files, f))
    if k == 'phs': return {'phs': [x for n, p in files for x in [['%d. %s' % (n + 1, names[n]), 0, 0, -1]] + stats(p, k, f)['phs']]}
    o = None
    for n, p in files:
        s = stats(p, k, f)
        if not o: o = {'cols': ['Point'] + s['cols'], 'rows': [], 'num': [v + 1 for v in s['num']]}
        o['rows'] += [['%d. %s' % (n + 1, names[n])] + r for r in s['rows']]
    return o
