"""현황 점검, 통신 진단, 세션 검색, TEP MTU 시험, Traceflow, TCP 분석."""
import concurrent.futures as cf, ipaddress as ipa, re, secrets, time
import analyzer, inspect_ as V
from devices import js, num


def walk(t):
    for k in ('mgr', 'edges', 'hosts'):
        s = list(t[k])
        while s: x = s.pop(); yield x; s += x.get('children', [])


def lbcache(f):
    """NSX가 모아 둔 LB 상태에서 Up이 아닌 가상 서버와 Pool 멤버만. 점검 한 번에 한 번만 읽는다."""
    with f.hlocks['lbc']:
        c = getattr(f, 'lbc', (0, []))
        if time.time() - c[0] < 120: return c[1]
        t, o = f.topo(), []; nv = {x['path']: x.get('display_name', '') for x in t.vs + t.pool}
        def one(l):
            try: j = f.nsx.get('/policy/api/v1%s/detailed-status?source=cached' % l['path'])
            except Exception: return []
            q = []
            for r in j.get('results', []):
                q += [(v['status'], '가상 서버', (l['display_name'], nv.get(v.get('virtual_server_path'), ''))) for v in r.get('virtual_servers', []) if v.get('status') not in ('UP', 'DISABLED')]
                q += [(m.get('status'), 'Pool 멤버', (l['display_name'], '%s %s:%s' % (nv.get(p.get('pool_path'), ''), m.get('ip_address'), m.get('port')))) for p in r.get('pools', []) for m in p.get('members', []) if m.get('status') not in ('UP', 'UNUSED', 'DISABLED')]
            return q
        with cf.ThreadPoolExecutor(8) as p:
            for q in p.map(one, t.lbs): o += q
        f.lbc = (time.time(), o[:500]); return f.lbc[1]


def health(f):
    """지금 이상한 것만 모은다. 확인 못 한 것은 정상으로 치지 않고 '확인 못 함'으로 남긴다."""
    out, ok = [], []
    def add(sev, cat, name, msg, tid='', view='', hint=''): out.append({'sev': sev, 'cat': cat, 'name': name, 'msg': msg, 'id': tid, 'view': view, 'hint': hint})
    def mgr():
        j = f.nsx.get('/api/v1/cluster/status'); bad = [g for g in (j.get('detailed_cluster_status') or {}).get('groups', []) if g.get('group_status') != 'STABLE']
        for k in ('mgmt_cluster_status', 'control_cluster_status'):
            if j.get(k, {}).get('status') != 'STABLE': add('bad', 'Manager', k, j.get(k, {}).get('status', '?'))
        for g in bad: add('bad', 'Manager', g.get('group_type'), g.get('group_status'))
        for x in f.tree_['mgr']:
            g, _ = f.sample(x)
            for k, v in g.items():
                if '디스크' in k and v >= 80 or '메모리' in k and v >= 90 or 'CPU' in k and v >= 100: add('warn', 'Manager', x['name'], '%s: %s' % (k.replace(' %', ''), '%.1f%%' % v), x['id'])
        ok.append('NSX Manager 클러스터 · 자원')
    def alarms():
        for a in V.alarms(f)['rows']: add('bad' if a[0]['!'] == 'bad' else 'warn', 'NSX 알람', '%s / %s' % (a[1], a[2]), a[4], '', '', a[5])
        ok.append('NSX 알람')
    def vcs():
        for i, v in (f.tree_.get('vc') or {}).items():
            if v.get('error'): add('unk', 'vCenter', v['name'], v['error']); continue
            for d in v['ds']:
                if not d['ok']: add('bad', '데이터스토어', d['name'], '접근할 수 없습니다')
                elif d['cap'] and d['free'] / d['cap'] < .1: add('warn', '데이터스토어', d['name'], '여유 공간 %.0f%%' % (100 * d['free'] / d['cap']))
            ok.append('vCenter %s: 호스트 연결, 데이터스토어' % v['name'])
    def edge(x):
        if x.get('error'): return add('unk', 'Edge', x['name'], x['error'])
        j = js(f.cli(x['ip'], 'get edge-cluster status | json'))
        t0 = any(r['kind'] == 'sr' and r.get('rtype') == 'T0' for r in x['children'])      # T0 없는 Edge(T1 · LB 전용)는 Routing Down이 평소 상태
        no = not t0 and str(j.get('node_status')) == 'Up (Routing Down)'; peers = set()
        if no: add('info', 'Edge', x['name'], 'Routing Down — 이 Edge에는 T0가 없습니다', x['id'], 'cl', 'T0를 두지 않는 Edge라면 정상입니다. T0가 있어야 하는 Edge라면 배치를 확인하십시오')
        elif not str(j.get('node_status')) == 'Up': add('bad', 'Edge', x['name'], 'Edge 노드 상태 %s' % j.get('node_status'), x['id'], 'cl')
        for k, v in (j.get('service_status') or {}).items():
            if v != 'Up' and not (no and k == 'routing_status'): add('bad', 'Edge', x['name'], '%s %s' % (k, v), x['id'], 'cl')
        for p in j.get('peers', []):
            for s in p.get('sessions', []):
                if s.get('state') == 'Concat Path Down' and no: peers.add(str(s.get('remote_ip')))
                elif s.get('state') != 'Up': add('bad', 'Edge', x['name'], '상대 Edge %s 채널 %s' % (s.get('remote_ip'), s.get('state')), x['id'], 'cl')
        if peers: add('warn', 'Edge', x['name'], '상대 Edge %s 채널 Concat Path Down' % ', '.join(sorted(peers)), x['id'], 'cl', 'T0가 없는 Edge의 Routing Down과 함께 나타납니다. BFD 세션과 T1의 Active/Standby가 정상인지 확인하십시오')
        for b in js(f.cli(x['ip'], 'get bfd-sessions | json')):
            if b.get('state') != 'up': add('bad', 'BFD', x['name'], '%s → %s %s (%s)' % (b.get('local_address'), b.get('remote_address'), b.get('state'), b.get('diag')), x['id'], 'bfd')
        g, c0 = f.sample(x); time.sleep(2); _, c1 = f.sample(x)
        g.update({k[2:]: c1[k] - v for k, v in c0.items() if k.endswith('드롭 pps') and k in c1})
        for k, v in g.items():
            if k.startswith('코어') and v >= 80: add('bad', 'Edge', x['name'], 'Datapath %s: %.0f%%' % (k.replace(' %', ''), v), x['id'], 'perf', '코어 하나만 높으면 큰 흐름 하나에 쏠린 것입니다')
            if k.endswith('드롭 pps') and v > 0: add('bad', 'Edge', x['name'], '%s: 점검하는 몇 초 동안 +%d' % (k.replace(' pps', ''), v), x['id'], 'ports')
            if k.startswith('GFW half-open') and v >= 1000: add('warn', 'GFW', x['name'], '%s: %d' % (k, v), x['id'], '', 'SYN에 응답이 없는 연결이 많습니다. 세션 검색에서 Source IP를 확인하십시오')
        for m in V.mempool(f, x)['rows']:
            if m[3] >= 85: add('warn', 'Edge', x['name'], '메모리 풀 %s %.0f%%' % (m[0], m[3]), x['id'], 'pool')
        for l in f.cli(x['ip'], 'get filesystem-stats').splitlines():
            m = re.search(r'(\d+)%\s+(\S+)$', l)
            if m and int(m.group(1)) >= 80: add('warn', 'Edge', x['name'], '디스크 %s %s%%' % (m.group(2), m.group(1)), x['id'], 'fs')
        nlb = [r for r in x['children'] if r['kind'] == 'lb' and r['ha'] == 'Active']; many = len(nlb) > 8
        if many:      # LB가 많으면 명령 하나로 전체 상태를 본다
            for m in re.finditer(r'Display-Name\s*:\s*(.*\S)\s*\n\s*Enabled\s*:\s*(\S+)\s*\n\s*LB-State\s*:\s*(\S+)', f.cli(x['ip'], 'get load-balancers status', timeout=180)):
                if m.group(2) == 'True' and m.group(3) != 'ready': add('bad', 'LB', m.group(1), 'LB 상태 %s' % m.group(3), x['id'])
            names = {r['name'] for r in nlb}
            for st, what, n in lbcache(f):
                if n[0] in names: add('bad', 'LB', n[0], '%s %s %s' % (what, n[1], st), next((r['id'] for r in nlb if r['name'] == n[0]), ''), 'vs' if what == '가상 서버' else 'hc')
        for r in x['children']:
            if r['kind'] == 'lb' and many: continue
            if r['kind'] == 'sr' and r['ha'] == 'Active' and 'T0' in r.get('rtype', ''):
                for b in V.bgp_rows(f, x['ip'], r['sr']):
                    if b[3] not in ('Established', 'Estab'): add('bad', 'BGP', x['name'], '%s → %s %s' % (r['name'], b[1], b[3]), r['id'], 'bgp')
            if r['kind'] == 'lb' and r['ha'] == 'Active':
                for p in V.lb_pool(f, r)['rows']:
                    if str(p[1]['v']).lower() != 'up' or p[2] != p[3]: add('bad' if str(p[1]['v']).lower() != 'up' else 'warn', 'LB', r['name'], 'Pool %s %s — 멤버 %s개 중 %s개 Up' % (p[0], p[1]['v'], p[2], p[3]), r['id'], 'hc')
                for v in V.lb_vs(f, r)['rows']:
                    if str(v[3]['v']).lower() != 'up': add('bad', 'LB', r['name'], '가상 서버 %s %s' % (v[0], v[3]['v']), r['id'], 'vs')
        ok.append('%s: HA, BFD, 코어, 드롭, 메모리, 디스크, BGP, LB' % x['name'])
    def host(x):
        if x.get('down'): add('bad', '호스트', x['name'], 'vCenter 연결 상태 %s' % x['down'], x['id'])
        if x.get('error'): return add('unk', '호스트', x['name'], x['error'])
        if x.get('mem', 0) >= 95: add('warn', '호스트', x['name'], '메모리 사용 %.0f%%' % x['mem'], x['id'])
        if x.get('lazy'): return ok.append('%s: 연결 상태, 메모리(vCenter)' % x['name'])
        if x.get('nossh'):
            if x.get('nonsx'): return ok.append('%s: 연결 상태, 메모리(vCenter)' % x['name'])
            return add('info', '호스트', x['name'], 'vCenter와 NSX 값만 확인했습니다 — ' + x['nossh'], x['id'], '', 'TEP, 드롭, DFW 세션까지 확인하려면 데이터 소스에서 ESX 계정을 등록하십시오')
        for b in V.hbfd(f, x)['rows']:
            if b[2]['v'] != 'up': add('bad', 'TEP', x['name'], '%s → %s %s' % (b[0], b[1], b[2]['v']), x['id'], 'bfd')
        o = f.ssh('host', x['ip']).run('esxcli network nic list')
        for l in o.splitlines()[2:]:
            c = l.split()
            if len(c) > 4 and c[3] == 'Up' and c[4] != 'Up': add('bad', '호스트', x['name'], '%s 링크 %s' % (c[0], c[4]), x['id'], 'nic')
        cmd = ';'.join('echo @%s; vsish -e cat /net/pNics/%s/stats | grep -E "^ *(Rx|Tx) (Dropped|Errors|Missed Errors):"' % (n['name'], n['name']) for n in x['children'] if n['kind'] == 'vmnic')
        cmd += ';echo @@;' + ';'.join('echo "@%s"; vsish -e cat /net/portsets/%s/ports/%s/vmxnet3/rxSummary 2>/dev/null | grep -E "running out of buffers|1st ring is full"' % (n['id'], n['portset'], n['port']) for v in x['children'] if v['kind'] == 'vm' for n in v['children'])
        def snap():
            d, cur = {}, ''
            for l in f.ssh('host', x['ip']).run(cmd).splitlines():
                if l.startswith('@'): cur = l[1:]
                elif ':' in l: k, _, v = l.strip().rpartition(':'); d[(cur, k)] = int(v) if v.isdigit() else 0
            return d
        a = snap(); time.sleep(3); b = snap()
        for k, v in b.items():
            if v > a.get(k, v): n = f.idx.get(k[0]); add('warn', '호스트', x['name'], '%s: 3초 동안 %s +%d' % (('%s.%s' % (n['vm'], n['name'])) if n else k[0], k[1], v - a[k]), n['id'] if n else x['id'])
        m = re.search(r'Free:(\d+)', f.ssh('host', x['ip']).run('vsish -e cat /memory/comprehensive')); t = re.search(r'Physical memory estimate:(\d+)', f.ssh('host', x['ip']).run('vsish -e cat /memory/comprehensive'))
        if m and t and int(m.group(1)) / int(t.group(1)) < .05: add('warn', '호스트', x['name'], '여유 메모리 %.1f%%' % (100 * int(m.group(1)) / int(t.group(1))), x['id'])
        z = re.search(r'pfstatepl\s.*?maxObj =\s*(-?\d+).*?inUse =\s*(\d+)', f.ssh('host', x['ip']).run('vsipioctl getmeminfo'))
        if z and int(z.group(1)) > 0 and int(z.group(2)) / int(z.group(1)) > .8: add('bad', 'DFW', x['name'], 'DFW 세션 %s / %s' % (z.group(2), z.group(1)), x['id'], 'vsip')
        ok.append('%s: TEP, NIC 링크, 드롭 증가, vNIC 버퍼, 메모리, DFW 세션' % x['name'])
    jobs = [('NSX Manager', mgr, ()), ('NSX 알람', alarms, ()), ('vCenter', vcs, ())] + [(e['name'], edge, (e,)) for e in f.tree_['edges']] + [(h['name'], host, (h,)) for h in f.tree_['hosts']]
    with cf.ThreadPoolExecutor(12) as p:
        fs = [(n, p.submit(fn, *a)) for n, fn, a in jobs]
        for n, r in fs:
            try: r.result()
            except Exception as e: add('unk', '점검', n, str(e) or type(e).__name__)
    o = {'bad': 0, 'warn': 1, 'unk': 2, 'info': 3}
    return {'t': time.time(), 'find': sorted(out, key=lambda z: (o[z['sev']], z['cat'])), 'ok': sorted(ok), 'edges': len(f.tree_['edges']), 'hosts': len(f.tree_['hosts']), 'mgr': len(f.tree_['mgr'])}


def find_sessions(f, q):
    """모든 Active 게이트웨이 인터페이스와 모든 vNIC에서 한 번에 찾는다."""
    ip = str(ipa.ip_address(q['ip'])); port = str(int(q['port'])) if q.get('port') else ''; seen, jobs = set(), []
    note = ''
    gl = [x for x in walk(f.tree_) if x['kind'] == 'lif' and x.get('gfw') and x['ha'] == 'Active']; big = len(gl) > 80; gset = None
    if big:      # 게이트웨이가 많으면 이 IP가 지나는 게이트웨이만 확인한다
        t = f.topo(); z = t.locate(ip); gws = {g for g in [z.get('gw'), z.get('nat_gw')] + [(t.lbp.get(v.get('lb_service_path')) or {}).get('connectivity_path') for v in z.get('vs', [])] + [p for p in [(t.t0[0]['path'] if len(t.t0) == 1 else '')]] if g}
        for m in t.pool:
            if any(q.get('ip_address') == ip for q in m.get('members', [])): gws |= {(t.lbp.get(v.get('lb_service_path')) or {}).get('connectivity_path') for v in t.vs if v.get('pool_path') == m['path']}
        gws |= {t.t0of(g) for g in gws if g}; nm = {t.names.get(g, '') for g in gws if g}; gset = {x['id'] for x in gl if x['ptype'] in ('uplink', 'service') and (x['router'].split('-', 1)[-1] in nm or not nm and x['router'].startswith('SR-') and any(x['router'] == 'SR-' + q.get('display_name', '') for q in t.t0))}; gset = set(sorted(gset)[:80])
        note = '게이트웨이가 많아 이 IP가 지나는 %s의 인터페이스 %d개만 확인했습니다' % (', '.join(sorted(n for n in nm if n)) or 'Tier-0', len(gset))
    if f.lazy:      # 호스트가 많으면 이 IP를 쓰는 VM의 호스트만 읽는다
        t = f.topo(); r = t.locate(ip); note = (note + '. ' if note else '') + 'DFW는 %s의 vNIC에서만 찾았습니다' % r['vm'] if r.get('vm') else '이 IP를 쓰는 VM을 찾지 못해 게이트웨이 방화벽만 확인했습니다'
    for x in walk(f.tree_):
        if f.lazy and x['kind'] == 'vnic' and x['id'] != r.get('vnic'): continue
        if big and x['kind'] == 'lif' and x['id'] not in gset: continue
        if x['kind'] == 'lif' and x.get('gfw') and x['ha'] == 'Active': jobs.append((x, 'GFW', '%s / %s / %s' % (x['edge_name'], x['router'], x['name'])))
        if x['kind'] == 'vnic' and x.get('filter'): jobs.append((x, 'DFW', '%s / %s.%s' % (x['host_name'], x['vm'], x['name'])))
    rows, errs = [], []
    with cf.ThreadPoolExecutor(8) as p:
        for (x, t, n), r in [(j, p.submit(f.sessions, j[0])) for j in jobs]:
            try:
                for s in r.result():
                    if ip not in (s['src'].rsplit(':', 1)[0], s['dst'].rsplit(':', 1)[0]): continue
                    if port and port not in (s['src'].rsplit(':', 1)[-1], s['dst'].rsplit(':', 1)[-1]): continue
                    k = (t, n if t == 'DFW' else x['edge'] + x['lif'], s['proto'], s['src'], s['dst'], s['dir'])
                    if k not in seen: seen.add(k); s.pop('raw', None); rows.append(dict(s, where=t, at=n, id=x['id']))
            except Exception as e: errs.append('%s: %s' % (n, e))
    return {'rows': rows[:2000], 'total': len(rows), 'points': len(jobs), 'errors': errs + ([note] if note else [])}


class Topo:
    """NSX 구성에서 IP의 위치를 찾는다."""
    LISTS = ('vif', 'vms', 'seg', 'nat', 'vs', 'pool', 'lbs', 't1', 't0', 'ports')

    @staticmethod
    def read(f):
        """NSX 구성 전체. 동기화할 때만 읽어 저장해 두고, 진단은 저장한 것을 쓴다."""
        g = f.nsx; S = lambda t: g.all('/policy/api/v1/search/query?query=resource_type:' + t)
        with cf.ThreadPoolExecutor(6) as p: r = [[r.result() for r in [p.submit(g.all, '/api/v1/fabric/vifs'), p.submit(g.all, '/api/v1/fabric/virtual-machines')] + [p.submit(S, t) for t in ('Segment', 'PolicyNatRule', 'LBVirtualServer', 'LBPool', 'LBService', 'Tier1', 'Tier0', 'SegmentPort')]]][0]
        cut = lambda L, k: [{q: x[q] for q in k if q in x} for x in L]
        d = dict(zip(Topo.LISTS, r)); d['vif'] = cut(d['vif'], ('owner_vm_id', 'lport_attachment_id', 'mac_address', 'ip_address_info')); d['vms'] = cut(d['vms'], ('external_id', 'display_name', 'power_state', 'host_id', 'source')); d['ports'] = cut(d['ports'], ('path', 'parent_path', 'attachment', 'display_name'))
        return d

    def __init__(self, f, raw):
        self.f = f
        for k in Topo.LISTS: setattr(self, k, raw[k])
        self.vsip, self.poolp, self.lbp, self.t1p = {}, {x['path']: x for x in self.pool}, {x['path']: x for x in self.lbs}, {x['path']: x for x in self.t1}
        for v in self.vs: self.vsip.setdefault(v.get('ip_address'), []).append(v)
        self.vifip = {}
        for v in self.vif:
            for y in v.get('ip_address_info', []):
                for i in y.get('ip_addresses', []): self.vifip.setdefault(i, v)
        self.nets = []
        for s in self.seg:
            for u in s.get('subnets') or []:
                try: self.nets.append((ipa.ip_network(u.get('network') or u['gateway_address'], False), s))
                except (KeyError, ValueError): pass
        self.names = {x['path']: x.get('display_name', x['path']) for x in self.t1 + self.t0 + self.seg}; self.byport = {(x.get('attachment') or {}).get('id'): x for x in self.ports}; self.vm = {x['external_id']: x for x in self.vms}

    def locate(self, ip):
        a, r = ipa.ip_address(ip), {'ip': ip}
        for n in self.nat:
            d = n.get('destination_network')
            if n.get('enabled', True) and n.get('action') in ('DNAT', 'REFLEXIVE') and d:
                try:
                    d = ipa.ip_network(d, False)
                    if a in d: r.update(dnat=n.get('translated_network'), nat_rule=n.get('display_name'), nat_gw=n['path'].split('/nat/')[0]); break
                except ValueError: pass
        if ip in self.vsip: r['vs'] = list(self.vsip[ip])
        for v in [self.vifip[ip]] if ip in self.vifip else []:
            if True:
                m = self.vm.get(v['owner_vm_id'], {}); p = self.byport.get(v.get('lport_attachment_id'), {}); r.update(vm=m.get('display_name'), power=m.get('power_state'), host=(m.get('source') or {}).get('target_display_name'), mac=v.get('mac_address'), port=p.get('path'), hostid=m.get('host_id'))
                self.f.ensure(m.get('host_id'))
                n = next((x for x in walk(self.f.tree_) if x['kind'] == 'vnic' and x['vm'] == m.get('display_name') and (x.get('mac') or '').lower() == (v.get('mac_address') or '').lower()), None)
                if n: r.update(vnic=n['id'], filter=bool(n.get('filter')), hid='host:' + (m.get('host_id') or ''), uplinks=self.uplinks(m.get('host_id'), n['portset']))
                break
        best = None
        for n, s in self.nets:
                if a in n and (not best or n.prefixlen > best[0]): best = (n.prefixlen, s)
        if best: r.update(seg=best[1].get('display_name'), gw=best[1].get('connectivity_path', ''), gw_name=self.names.get(best[1].get('connectivity_path', ''), ''), gwmac='02:50:56:56:44:52')
        return r

    def uplinks(self, hostid, ps):
        h = self.f.idx.get('host:' + (hostid or '')); return [x['id'] for x in (h or {}).get('children', []) if x['kind'] == 'vmnic' and x['portset'] == ps]

    def t0of(self, gw):
        if not gw: return ''
        if '/tier-0s/' in gw: return gw
        return (self.t1p.get(gw) or {}).get('tier0_path', '')

    def arm(self, gw):
        """T0에 붙지 않은 LB 전용 T1(one-arm)이면 서비스 인터페이스가 놓인 세그먼트의 게이트웨이"""
        for x in self.lifs(gw, ('service',)):
            try: g = self.locate(str(x['ip']).split('/')[0]).get('gw')
            except ValueError: continue
            if g: return g
        return ''

    def lifs(self, gw, ptypes):
        n = self.names.get(gw, ''); out = []
        for e in self.f.tree_['edges']:
            for r in e.get('children', []):
                if r['kind'] == 'sr' and r['ha'] == 'Active' and r['name'] == 'SR-' + n: out += [x for x in r['children'] if x['ptype'] in ptypes and x['router'] == r['name']]
        return out


def diagnose(f, q):
    src, dst = str(ipa.ip_address(q['src'].strip())), str(ipa.ip_address(q['dst'].strip())); proto = q.get('proto') or 'tcp'; port = int(q['port']) if q.get('port') else 0
    if proto not in ('tcp', 'udp', 'icmp') or not 0 <= port <= 65535: raise ValueError('프로토콜 또는 포트가 올바르지 않습니다')
    t = f.topo(); A, B0 = t.locate(src), t.locate(dst); hops, chk, pts = [], [], []
    jobs, bg = [], cf.ThreadPoolExecutor(8)
    def hop(kind, name, sub='', ids=(), leg=''): hops.append({'kind': kind, 'name': name, 'sub': sub, 'ids': [i for i in ids if i], 'leg': leg})
    def add(sev, name, msg, tid='', view=''): chk.append({'sev': sev, 'name': name, 'msg': msg, 'id': tid, 'view': view})
    pe = '' if proto == 'icmp' else ' port %d' % port if port else ''; 
    flt = lambda a, b, p=pe: 'host %s and host %s and %s%s' % (a, b, proto, p)
    def pt(i, e):
        if i and (i, e) not in pts: pts.append((i, e))
    final, leg = dst, flt(src, dst)
    def endpoint(X, who, e):
        if not X.get('vm'): return
        if X.get('power') != 'VM_RUNNING': add('bad', who, 'VM %s 전원 상태 %s' % (X['vm'], X.get('power')))
        else: add('ok', who, 'VM %s — %s, 세그먼트 %s' % (X['vm'], X.get('host'), X.get('seg', '(NSX 세그먼트 아님)')), X.get('vnic', ''))
        if X.get('vnic'):
            x = f.idx[X['vnic']]
            if X['filter']:
                jobs.append(bg.submit(dfw, x, who)); pt(x['id'] + '#pre', e); pt(x['id'] + '#post', e)
            else: add('warn', who + ' DFW', 'DFW 필터가 없습니다(Exclusion List이거나 NSX 세그먼트가 아님)', x['id']); pt(x['id'], e)
        else:
            h = f.idx.get('host:' + (X.get('hostid') or '')) or {}
            add('info' if h.get('nossh') else 'unk', who, '이 호스트에 ESX 계정이 없어 vNIC과 DFW를 확인하지 못했습니다' if h.get('nossh') else '호스트에서 vNIC을 찾지 못했습니다. 대상 목록을 새로 고치십시오')
    def dfw(x, who):
                try:
                    o = f.ssh('host', x['host']).run('vsipioctl getfilterstat -f %s' % x['filter']); a = [int(z) for z in re.search(r'v4 drop:\s*(\d+)\s+(\d+)', o).groups()]; time.sleep(2)
                    b = [int(z) for z in re.search(r'v4 drop:\s*(\d+)\s+(\d+)', f.ssh('host', x['host']).run('vsipioctl getfilterstat -f %s' % x['filter'])).groups()]; d = sum(b) - sum(a)
                    add('warn' if d else 'ok', who + ' DFW', '최근 2초 DFW 차단 %d 패킷(누적 수신 %d, 송신 %d)' % (d, b[0], b[1]), x['id'], 'rules')
                except Exception as ex: add('unk', who + ' DFW', str(ex))
    T0 = t.t0of(A.get('gw')) or t.t0of(B0.get('gw')) or t.t0of(B0.get('nat_gw')) or next((t.t0of((next((s for s in t.lbs if s['path'] == v.get('lb_service_path')), {})).get('connectivity_path', '')) for v in B0.get('vs', [])), '')
    if not T0 and len(t.t0) == 1: T0 = t.t0[0]['path']
    def north(e, gw):
        z = t.t0of(gw) or T0; u = t.lifs(z, ('uplink',))
        if u: hop('T0', t.names.get(z, z), '%s Active: %s' % (u[0]['edge_name'], ', '.join(x['name'] for x in u)), [x['id'] for x in u], e); [pt(x['id'], e) for x in u]
        elif z: add('unk', 'T0', '%s의 Active uplink를 찾지 못했습니다' % t.names.get(z, z))
        if gw and '/tier-1s/' in gw:
            l = t.lifs(gw, ('uplink',))
            if l: hop('T1', t.names.get(gw), 'Active %s' % l[0]['edge_name'], [x['id'] for x in l], e); [pt(x['id'], e) for x in l]; gfw(l[0], e)
            else: hop('T1', t.names.get(gw), '분산 라우팅(SR 없음)', (), e)
        for x in u: gfw(x, e)
    done = set()
    def gfw(x, e):
        if not x.get('gfw') or (x['id'], e) in done: return
        done.add((x['id'], e)); jobs.append(bg.submit(gfw1, x, e))
    def gfw1(x, e):
        ips = re.findall(r'host (\S+)', e)
        try:
            n = [s for s in f.sessions(x) if all(i in (s['src'].rsplit(':', 1)[0], s['dst'].rsplit(':', 1)[0]) for i in ips)]; st = sorted({s['state'] for s in n if s['state']})
            half = [s for s in n if re.search(r'SYN_SENT|SYN_RCVD|SYN', s['state'])]
            add('warn' if half else 'ok' if n else 'info', 'GFW 세션 %s / %s' % (x['router'], x['name']), '%d개%s' % (len(n), ' — ' + ', '.join(st[:4]) if st else '') if n else '지금 이 주소의 세션이 없습니다(트래픽이 없거나 여기까지 오지 않음)', x['id'], 'ses')
        except Exception as ex: add('unk', 'GFW 세션 %s' % x['name'], str(ex))
    hop('src', A.get('vm') or src, '%s%s' % (src, ' · ' + A['seg'] if A.get('seg') else ' · NSX 외부' if not A.get('vm') else ''), [A.get('vnic')], leg)
    if not A.get('vm') and not A.get('seg'): add('info', 'Source', '%s는 NSX 외부 주소로 보입니다' % src)
    endpoint(A, 'Source', leg)
    for u in A.get('uplinks', [])[:2]: pt(u, leg)
    B = B0; ext = not A.get('gw')
    if B.get('dnat'):
        new = B['dnat'].split('/')[0]
        if ext: north(leg, B['nat_gw'])
        hop('nat', 'DNAT ' + (B.get('nat_rule') or ''), '%s → %s' % (final, new), (), leg); add('ok', 'DNAT', '%s → %s (%s, %s)' % (final, new, B.get('nat_rule'), t.names.get(B['nat_gw'], '')))
        final = new; leg = flt(src, final); B = t.locate(final); ext = False
    if B.get('vs'):
        v = next((x for x in B['vs'] if not port or str(port) in x.get('ports', [])), None)
        if not v: add('bad', 'LB', '%s에 포트 %s 가상 서버가 없습니다(있는 포트: %s)' % (final, port, ', '.join(p for x in B['vs'] for p in x.get('ports', []))))
        else:
            s = next((x for x in t.lbs if x['path'] == v.get('lb_service_path')), {}); gw = s.get('connectivity_path', '')
            if ext: north(leg, gw if t.t0of(gw) else B.get('gw') or t.arm(gw) or gw)      # VIP 세그먼트가 다른 게이트웨이에 있으면 그 게이트웨이를 지난다
            lbx = [x for x in walk(f.tree_) if x['kind'] == 'lb' and x['ha'] == 'Active' and x['name'] == s.get('display_name')]; svc = t.lifs(gw, ('service',)) or t.lifs(gw, ('uplink',))
            hop('LB', 'LB ' + v.get('display_name', ''), 'VIP %s:%s%s' % (final, ','.join(v.get('ports', [])), ' · Active %s' % lbx[0]['edge'] if lbx else ''), [x['id'] for x in lbx + svc], leg); [pt(x['id'], leg) for x in svc]; [gfw(x, leg) for x in svc]
            if not v.get('enabled', True): add('warn', 'LB', 'NSX 가상 서버가 꺼져 있습니다. 다른 LB(Avi 등)가 같은 VIP를 처리하면 접속될 수 있습니다')
            po = next((x for x in t.pool if x['path'] == v.get('pool_path')), {}); hc = {}
            for x in lbx:
                try:
                    hc.update({r[0]: r for r in V.lb_hc(f, x)['rows']})
                    for r in V.lb_vs(f, x)['rows']:
                        if r[0] == v.get('display_name'): add('ok' if str(r[3]['v']).lower() == 'up' else 'bad', 'LB 가상 서버', '%s %s' % (r[0], r[3]['v']), x['id'], 'vs')
                except Exception as ex: add('unk', 'LB', str(ex))
            for m in po.get('members', [])[:16]:
                mp = int(m.get('port') or port or 0); r = hc.get('%s:%s' % (m['ip_address'], mp)); st = r[2]['v'] if r else '상태 검사 정보 없음'
                add('ok' if st == 'up' else 'bad' if r else 'unk', 'Pool 멤버', '%s:%s %s%s' % (m['ip_address'], mp, st, ' — ' + r[7] if r and st != 'up' else ''), lbx[0]['id'] if lbx else '', 'hc')
                M = t.locate(m['ip_address']); e2 = 'host %s and tcp port %d' % (m['ip_address'], mp) if mp else 'host %s' % m['ip_address']
                hop('dst', M.get('vm') or m['ip_address'], '%s:%s · %s' % (m['ip_address'], mp, M.get('host', '?')), [M.get('vnic')], e2); pt(svc[0]['id'] if svc else '', e2); endpoint(M, 'Pool 멤버', e2)
            if not po.get('members'): add('unk', 'LB Pool', '고정 멤버가 없습니다(Group 멤버이거나 Pool 미지정)')
            add('info', 'LB', 'LB를 지나면 주소가 바뀌므로 앞 구간과 서버 구간의 필터를 따로 잡았습니다')
            return finish(f, t, hops, chk, pts, A, jobs, bg)
    if B.get('seg') or B.get('vm'):
        g1, g2 = A.get('gw'), B.get('gw')
        if A.get('seg') and A.get('seg') == B.get('seg'): hop('sw', B['seg'], '같은 세그먼트 · L2', (), leg)
        elif ext and g2: north(leg, g2)
        elif g1 and not g2: north(leg, g1)
        elif g1 and g1 == g2: hop('T1' if '/tier-1s/' in g1 else 'T0', t.names.get(g1), '같은 게이트웨이 · 호스트에서 분산 라우팅', (), leg)
        elif g1 and g2:
            for g in (g1, g2):
                l = t.lifs(g, ('uplink',)) if '/tier-1s/' in g else []; hop('T1' if '/tier-1s/' in g else 'T0', t.names.get(g), 'Active %s' % l[0]['edge_name'] if l else '분산 라우팅', [x['id'] for x in l], leg); [pt(x['id'], leg) for x in l]; [gfw(x, leg) for x in l]
        hop('dst', B.get('vm') or final, '%s · %s' % (final, B.get('seg') or '물리/비 NSX'), [B.get('vnic')], leg)
        if not B.get('vm'): add('warn', 'Destination', '세그먼트 %s 대역이지만 이 IP를 가진 VM을 찾지 못했습니다' % B.get('seg'))
        endpoint(B, 'Destination', leg)
        for u in B.get('uplinks', [])[:2]: pt(u, leg)
    else:
        if not B.get('dnat') and A.get('gw'): north(leg, A['gw'])
        hop('dst', final, 'NSX 외부', (), leg); add('info', 'Destination', ('DNAT 다음 주소 %s는 NSX의 VM이나 VIP가 아닙니다. Avi 등 다른 LB의 VIP라면 그 장비에서 이어서 확인해야 합니다' if B0.get('dnat') else '%s는 NSX에 없는 주소입니다. T0 uplink 바깥은 물리 네트워크에서 확인해야 합니다') % final)
        snat = [n for n in t.nat if n.get('enabled', True) and n.get('action') == 'SNAT' and n.get('source_network') and inside(src, n['source_network'])]
        for n in snat: add('info', 'SNAT', '%s → %s (%s). T0 uplink에서는 바뀐 주소로 보입니다' % (src, n.get('translated_network'), n.get('display_name')))
    return finish(f, t, hops, chk, pts, A, jobs, bg)


def inside(ip, net):
    try: return ipa.ip_address(ip) in ipa.ip_network(net, False)
    except ValueError: return False


def finish(f, t, hops, chk, pts, A, jobs, bg):
    for j in jobs: j.result()
    bg.shutdown()
    for e in f.tree_['edges'] + f.tree_['hosts']:
        if e.get('error'): chk.append({'sev': 'unk', 'name': e['name'], 'msg': e['error'], 'id': '', 'view': ''})
    mg = {}
    for i, e in pts:
        if e not in mg.setdefault(i, []): mg[i].append(e)
    pts = [(i, v[0] if len(v) == 1 else ' or '.join('(%s)' % z for z in v)) for i, v in mg.items()]
    def nm(i): x = f.idx[i.split('#')[0]]; s = i.partition('#')[2]; return ('%s / %s / %s' % (x['edge_name'], x['router'], x['name']) if x['kind'] == 'lif' else '%s.%s%s' % (x['vm'], x['name'], {'pre': ' (DFW 전)', 'post': ' (DFW 후)'}.get(s, '')) if x['kind'] == 'vnic' else '%s / %s' % (x.get('host_name'), x['name']))
    o = {'bad': 0, 'warn': 1, 'unk': 2, 'info': 3, 'ok': 4}
    return {'hops': hops, 'checks': sorted(chk, key=lambda c: o[c['sev']]), 'points': [{'id': i, 'expr': e, 'name': nm(i)} for i, e in pts], 'trace': bool(A.get('port'))}


def tep_mtu(f, size):
    size = int(size)
    if not 500 <= size <= 8972: raise ValueError('크기는 500~8972입니다')
    ep, jobs = {}, []
    for h in f.tree_['hosts']:
        if h.get('error') or h.get('nossh'): continue
        for l in f.ssh('host', h['ip']).run('esxcfg-vmknic -l').splitlines():
            m = re.match(r'(vmk\d+)\s.*IPv4\s+(\d+\.\d+\.\d+\.\d+)\s.*\s(\d{4})\s+\d+\s+true\s+\S+\s+vxlan', l)
            if m: ep.setdefault(h['name'], []).append((h['ip'], m.group(1), m.group(2), int(m.group(3))))
    edges = {}
    for e in f.tree_['edges']:
        if e.get('error'): continue
        for t in js(f.cli(e['ip'], 'get tunnel-ports | json')): edges[t.get('local-vtep-ip')] = e['name']
    tg = [(x[2], n) for n, v in ep.items() for x in v] + [(i, n) for i, n in edges.items() if i]
    for n, v in ep.items():
        for ip, vmk, a, mtu in v: jobs += [(n, ip, vmk, a, mtu, d, dn) for d, dn in tg if d != a and dn != n]
    def one(j):
        n, ip, vmk, a, mtu, d, dn = j; o = f.ssh('host', ip).run('vmkping ++netstack=vxlan -d -s %d -c 3 -i 0.2 -W 1 -I %s %s 2>&1' % (size, vmk, d), timeout=20); m = re.search(r'(\d+) packets transmitted, (\d+) packets received', o); r = re.search(r'min/avg/max = \S+?/([\d.]+)', o); good = m and m.group(1) == m.group(2)
        return [n, vmk, a, dn, d, mtu, {'!': 'ok' if good else 'bad', 'v': '통과' if good else '실패'}, float(r.group(1)) if r else '', '' if good else (re.search(r'(Message too long|.*error.*)', o) or [m.group(0) if m else o.strip()[:80]])[0]]
    if len(jobs) > 400: raise ValueError('조합이 %d개라 너무 많습니다' % len(jobs))
    with cf.ThreadPoolExecutor(8) as p: rows = list(p.map(one, jobs))
    rows.sort(key=lambda r: r[6]['!'] == 'ok')
    return V.T(['호스트', 'vmk', 'Source TEP', '상대', 'Destination TEP', 'vmk MTU', '결과', '평균 RTT(ms)', '오류'], rows, (5, 7), 'ICMP 데이터 %d바이트 + 헤더 28바이트 = %d바이트, DF 설정. Edge TEP에서 시작하는 방향은 시험하지 않습니다' % (size, size + 28))


def traceflow(f, q):
    src, dst = str(ipa.ip_address(q['src'].strip())), str(ipa.ip_address(q['dst'].strip())); t = f.topo(); A, B = t.locate(src), t.locate(dst); proto = q.get('proto', 'tcp')
    if not A.get('port'): raise ValueError('Source IP는 NSX 세그먼트에 붙은 VM이어야 합니다')
    th = {'tcp': {'tcp_header': {'src_port': 40000, 'dst_port': int(q.get('port') or 80), 'tcp_flags': 2}}, 'udp': {'udp_header': {'src_port': 40000, 'dst_port': int(q.get('port') or 53)}}, 'icmp': {'icmp_echo_request_header': {'id': 1, 'sequence': 1}}}[proto]
    mac = B['mac'] if B.get('mac') and B.get('seg') and B['seg'] == A.get('seg') else A.get('gwmac', '02:50:56:56:44:52'); tid = 'nsx-ts-' + secrets.token_hex(6); p = '/policy/api/v1/infra/traceflows/' + tid
    body = {'source_id': A['port'], 'timeout': 10, 'is_transient': True, 'packet': {'resource_type': 'FieldsPacketData', 'transport_type': 'UNICAST', 'routed': True, 'frame_size': 128, 'eth_header': {'src_mac': A['mac'], 'dst_mac': mac}, 'ip_header': {'src_ip': src, 'dst_ip': dst, 'protocol': {'tcp': 6, 'udp': 17, 'icmp': 1}[proto], 'ttl': 64}, 'transport_header': th}}
    f.nsx.req('PUT', p, json=body)
    try:
        st = ''
        for _ in range(20):
            time.sleep(1); st = f.nsx.get(p).get('operation_state', '')
            if st in ('FINISHED', 'FAILED'): break
        o = f.nsx.get(p + '/observations').get('results', [])
    finally:
        try: f.nsx.req('DELETE', p)
        except RuntimeError as e:
            if ' 404 ' not in str(e): raise
    rows = []
    for n, x in enumerate(o, 1):
        k = x.get('resource_type', '').replace('TraceflowObservation', '').replace('Policy', ''); rows.append([n, {'!': 'bad' if 'Dropped' in k else 'ok' if 'Delivered' in k else '', 'v': k}, x.get('transport_node_name'), x.get('component_type'), x.get('component_name', ''), x.get('reason') or x.get('arp_fail_reason') or (('룰 %s' % x['acl_rule_id']) if x.get('acl_rule_id') else '')])
    v = V.T(['순서', '결과', '노드', '구성 요소', '이름', '사유 · 룰'], rows, (0,), 'NSX가 만든 시험 패킷이며 실제 트래픽이 아닙니다')
    d = [r for r in rows if r[1]['!'] == 'bad']; g = [r for r in rows if r[1]['!'] == 'ok']; v['verdict'] = {'sev': 'bad' if d else 'ok' if g else 'unk', 'msg': '%s의 %s %s에서 버려짐: %s' % (d[0][2], d[0][3], d[0][4], d[0][5]) if d else '목적지까지 전달됨' if g else '전달도 차단도 관찰되지 않음'}
    return v


def tcp(path):
    """TCP 이상을 흐름별로 센다. 캡처가 중간에 시작 · 종료되면 일부는 실제 이상이 아닐 수 있다."""
    F = {}
    for i, q in enumerate(analyzer.pcap_packets(path)):
        if i > 200000: break
        if q.get('proto') != 'tcp' or 'seq' not in q: continue
        a, b = (q['src'], q['sport']), (q['dst'], q['dport']); k = tuple(sorted((a, b))); s = F.setdefault(k, {'cli': None, 'syn': None, 'sa': None, 'seen': set(), 'ret': 0, 'rst': 0, 'zero': 0, 'n': 0, 'by': 0, 't0': q['t'], 't1': q['t'], 'fin': 0, 'synret': 0, 'rstby': ''})
        fl = q.get('flags', ''); s['n'] += 1; s['by'] += q.get('len', 0); s['t1'] = q['t']
        if 'S' in fl and 'A' not in fl:
            if s['syn'] is not None: s['synret'] += 1
            else: s['syn'] = q['t']; s['cli'] = a
        elif 'S' in fl and s['sa'] is None: s['sa'] = q['t']; s['cli'] = b
        if 'R' in fl: s['rst'] += 1; s['rstby'] = a[0]
        if 'F' in fl: s['fin'] += 1
        if q.get('win') == 0 and 'R' not in fl and 'S' not in fl: s['zero'] += 1
        if q.get('plen', 0) > 0:
            z = (a, q['seq'], q['plen'])
            if z in s['seen']: s['ret'] += 1
            s['seen'].add(z)
    rows = []
    for k, s in F.items():
        c = s['cli'] or k[0]; d = k[1] if k[0] == c else k[0]; p = []
        if s['syn'] is not None and s['sa'] is None and not s['rst']: p.append('SYN 응답 없음')
        if s['synret']: p.append('SYN 재전송 %d' % s['synret'])
        if s['ret']: p.append('재전송 %d' % s['ret'])
        if s['rst']: p.append('RST %d (%s)' % (s['rst'], s['rstby']))
        if s['zero']: p.append('Zero Window %d' % s['zero'])
        rows.append(['%s:%s' % c, '%s:%s' % d, s['n'], s['by'], round(s['t1'] - s['t0'], 3), round((s['sa'] - s['syn']) * 1000, 2) if s['syn'] is not None and s['sa'] is not None else '', {'!': 'bad', 'v': ', '.join(p)} if p else ''])
    rows.sort(key=lambda r: (not r[6], -r[2])); bad = sum(1 for r in rows if r[6])
    return V.T(['Client', 'Server', '패킷', '바이트', '지속(초)', 'SYN→SYN/ACK(ms)', '이상'], rows[:500], (2, 3, 4, 5), 'TCP 흐름 %d개 중 이상이 보인 흐름 %d개. 재전송은 같은 순번의 데이터가 다시 잡힌 수라서 uplink처럼 같은 패킷이 두 번 지나는 지점에서는 실제보다 많을 수 있습니다' % (len(rows), bad))
