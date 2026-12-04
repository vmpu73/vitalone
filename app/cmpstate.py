"""상태 비교 — 글자가 아니라 뜻을 비교한다. 가동 시간, 누적 카운터, 조회 시각, 동적 ARP는 차이로 보지 않는다."""
import re
S = lambda v: str(v.get('v') if isinstance(v, dict) else v if v is not None else '').strip()
# 보기: (분류, 식별 열, 비교 열{열: 나빠졌을 때 심각도}, 사라졌을 때, 생겼을 때, 열 이름)
R = {
    ('edge', 'cl'): ('Edge and HA state', ['Item'], {'Value': 'bad'}, 'warn', 'info', ['Item', 'Value']),
    ('edge', 'ports'): ('Physical ports', ['Port'], {'Link': 'bad', 'Speed': 'warn', 'Duplex': 'warn'}, 'bad', 'info', ['Port', 'Link', 'Speed', 'Duplex', 'MAC', 'Rx errors', 'Rx missed', 'No buffer', 'Tx drops']),
    ('edge', 'bfd'): ('BFD sessions', ['Type', 'Local', 'Remote'], {'State': 'bad'}, 'bad', 'info', ['Type', 'Local', 'Remote', 'State', 'Encapsulation', 'Interval (ms)', 'Diagnostic', 'Last down (UTC)', 'Last up (UTC)']),
    ('edge', 'tun'): ('TEP tunnels', ['Local TEP', 'Remote TEP'], {'Admin state': 'bad', 'MTU': 'warn'}, 'bad', 'info', ['Encap', 'Local TEP', 'Remote TEP', 'MTU', 'Admin state', 'Rx packets', 'Tx packets', 'Rx drops', 'Tx drops']),
    ('edge', 'ctl'): ('Manager and Controller connections', ['Peer'], {'State': 'bad'}, 'bad', 'info', None),
    ('sr', 'bgp'): ('BGP neighbors', ['AF', 'Neighbor'], {'State': 'bad', 'BFD': 'bad', 'Remote AS': 'warn', 'Local AS': 'warn'}, 'bad', 'info', ['AF', 'Neighbor', 'Remote AS', 'State', 'Uptime', 'BFD', 'Received prefixes', 'Advertised prefixes', 'Local AS']),
    ('sr', 'fwd'): ('Forwarding table', ['Prefix', 'Gateway', 'Interface'], {}, 'warn', 'info', ['Prefix', 'Gateway', 'Interface', 'Gateway MAC']),
    ('sr', 'rt'): ('Routes', ['Prefix', 'Type', 'Next Hop'], {'AD': 'info', 'Metric': 'info', 'Selected': 'warn'}, 'warn', 'info', ['Prefix', 'Type', 'Next Hop', 'Interface', 'AD', 'Metric', 'Selected']),
    ('sr', 'arp'): ('ARP (MAC changes only)', ['IP', 'Interface'], {'MAC': 'warn'}, None, None, ['IP', 'MAC', 'State', 'Interface', 'ARP request failed', 'Last change (UTC)']),
    ('lb', 'vs'): ('Virtual servers', ['Virtual Servers'], {'State': 'bad', 'VIP': 'warn', 'Port': 'warn'}, 'bad', 'info', ['Virtual Servers', 'VIP', 'Port', 'State']),
    ('lb', 'pool'): ('Pools', ['Pool'], {'State': 'bad', 'Up': 'warn', 'Member': 'warn'}, 'bad', 'info', ['Pool', 'State', 'Member', 'Up', 'Backup Up']),
    ('lb', 'hc'): ('Pool members', ['Member', 'Check'], {'State': 'bad'}, 'warn', 'info', ['Member', 'Check', 'State', 'Success count', 'Fail count', 'Checked at (UTC)', 'State change (UTC)', 'Reason · response code']),
    ('host', 'bfd'): ('Host TEP tunnels', ['Local TEP', 'Remote TEP'], {'State': 'bad'}, 'bad', 'info', ['Local TEP', 'Remote TEP', 'State', 'Diagnostic', 'Flap', 'Rx', 'Tx']),
    ('host', 'nic'): ('Physical NICs', ['NIC'], {'Link': 'bad', 'Admin': 'warn', 'Speed': 'warn', 'MTU': 'warn'}, 'bad', 'info', None),
    ('host', 'vmk'): ('VMkernel interfaces', ['Interface'], {'IP': 'bad', 'MTU': 'warn', 'Enabled': 'bad'}, 'bad', 'info', None),
    ('host', 'route'): ('Host routes', ['Network', 'Gateway', 'Interface'], {}, 'warn', 'info', None),
    ('host', 'dvs'): ('Distributed switches', ['Switch', 'Setting'], {'Value': 'warn'}, 'warn', 'info', None),
    ('host', 'filter'): ('DFW filters on vNICs', ['Filter'], {}, 'warn', 'info', None),
    ('host', 'stor'): ('Storage paths', ['Path'], {'State': 'bad'}, 'bad', 'info', None),
    ('host', 'sys'): ('ESX version', ['Item'], {'Value': 'info'}, 'info', 'info', None)}
TITLE = {('edge', 'Edge cluster · HA'): 'cl', ('edge', 'Physical ports'): 'ports', ('edge', 'BFD'): 'bfd', ('edge', 'TEP tunnels'): 'tun', ('edge', 'Manager · Controller connection'): 'ctl', ('sr', 'BGP'): 'bgp', ('sr', 'Forwarding table'): 'fwd', ('sr', 'Route'): 'rt', ('sr', 'ARP'): 'arp', ('lb', 'Virtual Servers'): 'vs', ('lb', 'Pool'): 'pool', ('lb', 'Member health checks'): 'hc',
         ('host', 'TEP tunnels (BFD)'): 'bfd', ('host', 'NICs'): 'nic', ('host', 'VMkernel'): 'vmk', ('host', 'Routing · ARP'): 'route', ('host', 'VDS'): 'dvs', ('host', 'DFW filters'): 'filter', ('host', 'Storage paths'): 'stor', ('host', 'Version · time · load'): 'sys'}
wanted = lambda kind, k: (kind, k) in R


def raw(k, L):
    """텍스트 출력에서 비교할 값만 뽑는다."""
    o = []
    if k == 'ctl':
        sec = ''
        for l in L:
            if re.match(r'\[\w+\]', l): sec = l.strip('[] \n')
            m = re.match(r'\s*-?\s*(\d+\.\d+\.\d+\.\d+)\s+(.*)', l)
            if m: s = re.search(r'\b(not connected|not used|connected|disconnected|standby|down|up)\b', m.group(2), re.I); o.append({'Peer': '%s %s' % (sec, m.group(1)), 'State': s.group(1).lower() if s else m.group(2).strip()[:40]})
    elif k == 'nic':
        for l in L:
            m = re.match(r'(vmnic\d+)\s+\S+\s+\S+\s+(\S+)\s+(\S+)\s+(\d+)\s+\S+\s+\S+\s+(\d+)', l)
            if m: o.append(dict(zip(('NIC', 'Admin', 'Link', 'Speed', 'MTU'), m.groups())))
    elif k == 'vmk':
        for l in L:
            m = re.match(r'(vmk\d+)\s.*?IPv4\s+(\d+\.\d+\.\d+\.\d+)\s.*?\s([0-9a-f:]{17})\s+(\d+)\s+\d+\s+(\w+)', l)
            if m: o.append({'Interface': m.group(1), 'IP': m.group(2), 'MTU': m.group(4), 'Enabled': m.group(5)})
    elif k == 'route':
        for l in L:
            if l.startswith('Neighbor'): break
            m = re.match(r'(default|\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(vmk\d+)', l)
            if m: o.append({'Network': m.group(1) + ' ' + m.group(2), 'Gateway': m.group(3), 'Interface': m.group(4)})
    elif k == 'dvs':
        sw = ''
        for l in L:
            if l and not l.startswith(' '): sw = l.strip(); continue
            m = re.match(r'\s{3}(MTU|Uplinks|CDP Status|Configured Ports):\s*(.*)', l)
            if m and sw: o.append({'Switch': sw, 'Setting': m.group(1), 'Value': m.group(2).strip()})
    elif k == 'filter':
        for l in L:
            m = re.search(r'name:\s*(nic-\S+)', l)
            if m: o.append({'Filter': m.group(1)})
    elif k == 'stor':
        p = ''
        for l in L:
            m = re.match(r'\s*Runtime Name:\s*(\S+)', l); q = re.match(r'\s+State:\s*(\S+)', l)
            if m: p = m.group(1)
            elif q and p: o.append({'Path': p, 'State': q.group(1)}); p = ''
    elif k == 'sys':
        for l in L[:1]: o.append({'Item': 'Version', 'Value': l.strip()})
    return o


def parse(data):
    """저장본을 {(장비, 대상, 종류, 보기): [행]} 으로. 이전 형식(줄 목록)도 읽는다."""
    out = {}
    for key, v in data.items():
        p = key.split(' › ')
        if len(p) < 2: continue
        dev, obj, t = p[0], p[1] if len(p) > 2 else '', p[-1]
        if isinstance(v, dict): kind, k, cols, rows, L = v['kind'], v['k'], v.get('cols'), v.get('rows'), v.get('raw')
        else:
            kind = k = None
            for (kd, tt), kk in TITLE.items():
                if tt == t and (kd in ('sr', 'lb')) == bool(obj): kind, k = kd, kk; break
            if not k: continue
            cols, rows, L = R[(kind, k)][5], None, v
            if cols: rows = [l.split(' | ') for l in v]
        if (kind, k) not in R: continue
        c = R[(kind, k)][5]
        if rows is not None:
            if cols and cols[0] == 'Error': out[(dev, obj, kind, k)] = None; continue
            out[(dev, obj, kind, k)] = [dict(zip(c, map(S, r))) for r in rows]
        else: out[(dev, obj, kind, k)] = raw(k, L or [])
    return out


def sec(t):
    """05w5d09h, 1d10h32m, 01:02:03 → 초"""
    m = re.match(r'(\d+):(\d\d):(\d\d)$', t or '')
    if m: return int(m[1]) * 3600 + int(m[2]) * 60 + int(m[3])
    z = re.findall(r'(\d+)([ywdhms])', t or '')
    return sum(int(n) * {'y': 31536000, 'w': 604800, 'd': 86400, 'h': 3600, 'm': 60, 's': 1}[u] for n, u in z) if z else None


num = lambda v: int(v) if re.match(r'-?\d+$', v or '') else None
UPW = ('up', 'established', 'estab', 'connected', 'active', 'true', 'ready')
clean = lambda v: re.sub(r'\s*\((since|from)[^)]*\)', '', v).strip()


def diff(A, B, ta, tb):
    """A 이전, B 이후. 변경 목록과 무엇을 몇 개 비교했는지."""
    a, b = parse(A), parse(B); ch, cat, gap = [], {}, max(0, tb - ta)
    for key in sorted(set(a) | set(b)):
        dev, obj, kind, k = key; name, ids, fields, gone, new, _ = R[(kind, k)]; c = cat.setdefault(name, {'n': 0, 'ch': 0, 'unk': 0, 'sev': 'ok', 'why': []})
        def add(sv, item, what, x, y, why=''):
            ch.append({'sev': sv, 'cat': name, 'dev': dev, 'obj': obj, 'item': item, 'what': what, 'a': x, 'b': y, 'why': why}); c['ch'] += 1; o = ('ok', 'info', 'warn', 'bad')
            if o.index(sv) > o.index(c['sev']): c['sev'] = sv
        x, y = a.get(key), b.get(key)
        if x is None or y is None:
            c['unk'] += 1; it = 'All items'
            if key not in a: w = 'Not in the earlier state (saved by an earlier VitalOne version, or not present then)'
            elif x is None: w = 'Could not be read when the earlier state was saved'
            elif key not in b: w = 'Not in the later state'; add('warn', it, 'Not found now', 'Present', 'Missing', 'Read in the earlier state but not now: removed, or the device could not be read')
            else: w = 'Could not be read now'; add('warn', it, 'Could not be read now', 'Read', 'Error', 'Check the device connection and read it again')
            if w not in c['why']: c['why'].append(w)
            continue
        K = lambda r: tuple(r.get(i, '') for i in ids); X, Y = {}, {}
        for r in x: X[K(r)] = r
        for r in y: Y[K(r)] = r
        c['n'] += len(set(X) | set(Y))
        for i in sorted(set(X) | set(Y)):
            it = ' '.join(z for z in i if z); r, q = X.get(i), Y.get(i)
            if q is None:
                if gone: add('bad' if k in ('rt', 'fwd') and i[0] in ('0.0.0.0/0', '::/0') or k == 'route' and i[0].startswith('default') else gone, it, 'Removed', 'Present', 'Missing', 'Present before, not found now')
                continue
            if r is None:
                if new: add(new, it, 'Added', 'Missing', 'Present')
                continue
            for f, sv in fields.items():
                u, v = clean(r.get(f, '')), clean(q.get(f, ''))
                if u == v and r.get(f) != q.get(f) and k == 'cl' and re.search(r'active|standby', u, re.I): add('warn', it, 'Changed and came back', r.get(f), q.get(f), 'The HA state changed between the two states and returned to the same state'); continue
                if u == v or not u and not v: continue
                if f == 'Link' and 'not in use' in (u.lower(), v.lower()) and {u.lower(), v.lower()} <= {'not in use', 'down'}: continue      # 쓰지 않는 포트: 예전 판은 down, 지금 판은 Not in use로 표시
                if k == 'ctl': sv = 'info' if any(clean(z.get('State', '')).lower() == 'connected' for z in Y.values()) else 'bad'      # 연결된 컨트롤러가 바뀌는 것은 평상시 재분배다. 하나도 연결되지 않았을 때만 장애
                if k == 'dvs' and f == 'Value' and sorted(u.replace(' ', '').split(',')) == sorted(v.replace(' ', '').split(',')): continue      # Uplinks 순서만 다른 것
                if v.lower() in UPW and u.lower() not in UPW: sv = 'info'      # 좋아진 변경
                if f == 'Up' and num(v) is not None and num(u) is not None and num(v) > num(u): sv = 'info'
                if f == 'Value' and k == 'cl' and not re.search(r'down|fail|unknown|error|disc', v, re.I): sv = 'warn' if re.search(r'active|standby', u + v, re.I) or 'last down' in it.lower() else 'info'
                add(sv, it, f, u or '(empty)', v or '(empty)', 'Failover occurred' if k == 'cl' and re.search(r'active|standby', u, re.I) and re.search(r'active|standby', v, re.I) else '')
            if k == 'bgp':
                u, v = sec(r.get('Uptime')), sec(q.get('Uptime'))
                ut = q.get('Uptime') or ''; tol = 5 if ':' in ut else 7200 if 'w' in ut else 120      # 표기의 해상도만큼 여유: hh:mm:ss 초, XdYhZm 분, XwYdZh 시간
                if u is not None and v is not None and r.get('State') == q.get('State') and v < u + gap - tol: add('warn', it, 'Session restarted', r['Uptime'], q['Uptime'], 'The neighbor went down and came back between the two states')
                for f, big in (('Received prefixes', True), ('Advertised prefixes', False)):
                    m, n = num(r.get(f)), num(q.get(f))
                    if m is not None and n is not None and m != n: add('bad' if m and not n else 'warn' if n < m * .9 else 'info', it, f, str(m), str(n))
            if kind == 'edge' and k == 'bfd' and r.get('Last down (UTC)') != q.get('Last down (UTC)') and r.get('State') == q.get('State'): add('warn', it, 'Went down and recovered', r.get('Last down (UTC)'), q.get('Last down (UTC)'))
            if kind == 'host' and k == 'bfd' and (num(q.get('Flap')) or 0) > (num(r.get('Flap')) or 0): add('warn', it, 'Flap count', r.get('Flap'), q.get('Flap'), 'The tunnel went down and came back between the two states')
            # Standby Edge는 직접 점검하지 않고(성공 0회) 2분마다 받은 상태의 시각만 바꾼다. 직접 점검한 값으로만 판정한다
            if k == 'hc' and (num(r.get('Success count')) or 0) > 0 and (num(q.get('Success count')) or 0) > 0 and r.get('State change (UTC)') and q.get('State change (UTC)') and r['State change (UTC)'] != q['State change (UTC)'] and r.get('State') == q.get('State'): add('warn', it, 'Went down and recovered', r['State change (UTC)'], q['State change (UTC)'])
            for f in ('Rx errors', 'Rx missed', 'No buffer', 'Tx drops', 'Rx drops'):
                m, n = num(r.get(f)), num(q.get(f))
                if k in ('ports', 'tun') and m is not None and n is not None and n > m: add('warn' if n - m >= 100 else 'info', it, f + ' increased', str(m), str(n), '+%d' % (n - m))
    o = {'bad': 0, 'warn': 1, 'info': 2}
    return {'changes': sorted(ch, key=lambda z: (o[z['sev']], z['cat'], z['dev']))[:2000], 'total': len(ch), 'cats': [dict(v, name=k) for k, v in cat.items()]}
