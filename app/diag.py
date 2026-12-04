"""현황 점검, 통신 진단, 세션 검색, TEP MTU 시험, Traceflow, TCP 분석."""
import concurrent.futures as cf, ipaddress as ipa, re, secrets, threading, time
import analyzer, inspect_ as V
from devices import js, num



def ipq(v, what):
    """입력한 IP를 확인한다. 비었거나 틀리면 무엇을 고치면 되는지 알려 준다."""
    v = (v or '').strip()
    if not v: raise ValueError('Enter the %s' % what)
    try: return str(ipa.ip_address(v))
    except ValueError: raise ValueError('%s is not a valid IP address: %s' % (what, v))

def walk(t):
    for k in ('mgr', 'edges', 'hosts'):
        s = list(t[k])
        while s: x = s.pop(); yield x; s += x.get('children', [])


def lbcache(f, names):
    """NSX가 모아 둔 LB 상태에서 Up이 아닌 가상 서버와 Pool 멤버만. 점검하는 Edge의 LB만 읽는다."""
    with f.hlocks['lbc']:
        t, o = f.topo(), []; nv = {x['path']: x.get('display_name', '') for x in t.vs + t.pool}
        def one(l):
            try: j = f.nsx.get('/policy/api/v1%s/detailed-status?source=cached' % l['path'])
            except Exception: return []
            q = []
            for r in j.get('results', []):
                q += [(v['status'], 'Virtual server', (l['display_name'], nv.get(v.get('virtual_server_path'), ''))) for v in r.get('virtual_servers', []) if v.get('status') not in ('UP', 'DISABLED')]
                q += [(m.get('status'), 'Pool member', (l['display_name'], '%s %s:%s' % (nv.get(p.get('pool_path'), ''), m.get('ip_address'), m.get('port')))) for p in r.get('pools', []) for m in p.get('members', []) if m.get('status') not in ('UP', 'UNUSED', 'DISABLED')]
            return q
        with cf.ThreadPoolExecutor(4) as p:
            for q in p.map(one, [l for l in t.lbs if l.get('display_name') in names][:200]): o += q
        return o[:500]


HPAR = 4      # Health Check가 동시에 접속하는 장비 수


def health(f, ids, only=None):
    """대상마다 검사 항목, 현재 값, 기준, 판정을 남긴다. 검사 하나가 실패해도 나머지는 계속하고, 확인 못 한 것은 정상으로 치지 않는다."""
    if ids is None: raise ValueError('Select the devices to check')
    W = lambda k: only is None or k in only
    out, objs, tl, L = [], [], threading.local(), threading.Lock(); prog = f.hprog = {'n': 0, 'total': 0, 'now': []}
    def add(sev, cat, name, msg, tid='', view='', hint='', raw=False):
        z = {'sev': sev, 'cat': cat, 'name': name, 'msg': msg, 'id': tid, 'view': view, 'hint': hint}
        if raw: z['raw'] = 1      # 장비가 쓴 원문: 화면 번역기가 건드리지 않게 표시
        with L: out.append(z)
        if getattr(tl, 'cur', None) is not None: tl.cur.append(z)
    def obj(kind, name, tid=''):
        o = {'kind': kind, 'name': name, 'id': tid, 'items': []}
        with L: objs.append(o)
        return o
    def item(o, name, crit, fn, view=''):
        """fn은 현재 값을 돌려주고 문제는 add로 남긴다."""
        tl.cur = []
        try: val = fn()
        except Exception as e: val = ''; add('unk', o['kind'], o['name'], '%s: %s' % (name, str(e) or type(e).__name__), o['id'], view)
        rank = ['bad', 'warn', 'unk', 'info']; sv = min((z['sev'] for z in tl.cur), key=rank.index, default='ok')
        o['items'].append({'check': name, 'crit': crit, 'val': '' if val is None else str(val), 'sev': sv, 'msgs': [{'raw': z['msg'], 'pre': z['name'] if z['name'] != o['name'] else ''} if z.get('raw') else (z['name'] + ': ' + z['msg'] if z['name'] and z['name'] != o['name'] else z['msg']) for z in tl.cur][:20], 'n': len(tl.cur), 'view': view}); tl.cur = None
    def syn():
        """vCenter 값은 인벤토리 동기화 때 읽은 것이다. 시각을 붙이고, 30분이 넘었으면 지금 상태로 보지 않는다"""
        t = (f.tree_ or {}).get('t') or 0
        if not t: return ''
        if time.time() - t > 1800 and getattr(tl, 'cur', None) is not None and not any(z['cat'] == 'vCenter' and z['name'] == 'Inventory' for z in tl.cur): add('unk', 'vCenter', 'Inventory', 'Read at the inventory sync %s, not now. Select Sync on the top bar, then run the check again' % time.strftime('%m-%d %H:%M', time.localtime(t)))
        return ' (synced %s)' % time.strftime('%H:%M', time.localtime(t))
    def skip(o, name, why): o['items'].append({'check': name, 'crit': '', 'val': '', 'sev': 'skip', 'msgs': [why], 'n': 0, 'view': ''})
    def nm(k, x):
        import numa
        v = getattr(numa, k)(f, x)
        for sv, m in v['find']: add(sv, 'NUMA', x['name'], m, x['id'], 'numa')
        n = str(v['sections'][0]['rows'][0][0 if k == 'host' else 1])
        if not n.isdigit(): add('unk', 'NUMA', x['name'], n, x['id'], 'numa')
        return '%s NUMA node%s' % (n, '' if n == '1' else 's') if n.isdigit() else n
    def mgr():
        o = obj('NSX Manager', 'NSX Manager cluster'); box = {}
        def cl():
            j = box['j'] = f.nsx.get('/api/v1/cluster/status'); r = []
            for k, t in (('mgmt_cluster_status', 'Management'), ('control_cluster_status', 'Control')):
                st = j.get(k, {}).get('status', '?'); r.append('%s %s' % (t, st))
                if st != 'STABLE': add('bad', 'Manager', t + ' cluster', st)
            return ', '.join(r)
        def gr():
            g = (box['j'].get('detailed_cluster_status') or {}).get('groups', [])
            for x in g:
                if x.get('group_status') != 'STABLE': add('bad', 'Manager', x.get('group_type'), x.get('group_status'))
            return '%d of %d stable' % (sum(x.get('group_status') == 'STABLE' for x in g), len(g))
        item(o, 'Cluster status', 'STABLE', cl); item(o, 'Service groups', 'All STABLE', gr)
        pm = [x for x in f.tree_['mgr'] if x['id'] in ids] or f.tree_['mgr']      # 고른 Manager 노드만. 고르지 않았으면 전부
        for x in pm:
            m = obj('NSX Manager', x['name'], x['id']); b = {}
            def res(key, lim, crit, x=x, b=b):
                if 'g' not in b: b['g'] = f.sample(x)[0]
                v = {k: v for k, v in b['g'].items() if key in k}
                for k, n in v.items():
                    if n >= lim: add('bad' if n >= crit else 'warn', 'Manager', x['name'], '%s: %.1f%%' % (k.replace(' %', ''), n), x['id'])
                return ', '.join('%s %.0f%%' % (k.replace(' %', ''), n) for k, n in sorted(v.items(), key=lambda z: -z[1])[:3])
            def la(x=x, b=b):
                # load average는 CPU 사용률이 아니다: 디스크 · 메모리를 기다리는 프로세스도 센다. NSX 화면의 CPU 사용률과 다를 수 있다
                st = b['st'] = f.nsx.get('/api/v1/cluster/nodes/%s/status' % x['node']).get('system_status') or {}
                c, l = st.get('cpu_cores') or 0, (st.get('load_average') or [0, 0, 0])
                if not c: return 'Not reported'
                r = 100 * l[1] / c
                if r >= 200: add('warn', 'Manager', x['name'], 'Load average (5 min) %.1f on %d vCPUs (%.0f%% per vCPU): processes are waiting for CPU or disk. NSX shows CPU usage, which can be lower than this.' % (l[1], c, r), x['id'])
                return 'Load %.1f on %d vCPUs (%.0f%%)' % (l[1], c, r)
            item(m, 'Load average per vCPU (5 min)', 'Below 200%', la, 'live')
            # 기준 = NSX 자체 알람 정의(GET /api/v1/events/manager_health.*): 메모리 High 90 · Very High 95, 디스크 High 80 · Very High 90
            for k, t, l, c in (('Memory', 'Memory', 90, 95), ('Disk', 'Disk', 80, 90)): item(m, t, 'Below %d%% (NSX alarm threshold)' % l, lambda k=k, l=l, c=c: res(k, l, c), 'live')
        if len(f.tree_['mgr']) > 1:
            def size():
                z = {}
                for x in f.tree_['mgr']:
                    st = f.nsx.get('/api/v1/cluster/nodes/%s/status' % x['node']).get('system_status') or {}
                    z[x['name']] = (st.get('cpu_cores') or 0, -(-(st.get('mem_total') or 0) // 1048576))      # 커널이 보고하는 값은 설정값보다 조금 작다(24 GB → 23.4): 올림
                txt = ', '.join('%s %d vCPU %d GB' % (n, c, g) for n, (c, g) in sorted(z.items()))
                if len(set(z.values())) > 1: add('warn', 'Manager', 'NSX Manager cluster', 'Manager nodes have different sizes: %s. The smallest node runs out of CPU and memory first.' % txt)
                return txt
            item(o, 'Node sizes', 'All the same', size)
    def alarms():
        o = obj('NSX alarms', 'Open alarms')
        def a():
            r = V.alarms(f)['rows']
            for a in r: add('bad' if a[0]['!'] == 'bad' else 'warn', 'NSX alarms', '%s %s / %s · %s' % (a[0]['v'], a[1], a[2], a[3]), a[4]['raw'], '', '', a[5]['raw'], True)
            return '%d open' % len(r)
        item(o, 'Open alarms', 'None', a)
    def vcs():
        for i, v in (f.tree_.get('vc') or {}).items():
            o = obj('vCenter', v['name'])
            def con(v=v):
                if v.get('error'): raise RuntimeError(v['error'])
                return 'Connected' + syn()
            def ds(v=v):
                for d in v['ds']:
                    if not d['ok']: add('bad', 'Datastore', d['name'], 'Not accessible')
                    elif d['cap'] and d['free'] / d['cap'] < .1: add('warn', 'Datastore', d['name'], 'Free space %.0f%%' % (100 * d['free'] / d['cap']))
                return '%d datastores' % len(v['ds']) + syn()
            item(o, 'Connection', 'Connected', con)
            if not v.get('error'): item(o, 'Datastores', 'Accessible, 10% or more free', ds)
    def edge(x):
        o = obj('Edge', x['name'], x['id']); ip = x['ip']; b = {}
        if x.get('error'):
            def er(): raise RuntimeError(x['error'])
            return item(o, 'Connection', 'Reachable', er)
        t0 = any(r['kind'] == 'sr' and r.get('rtype') == 'T0' for r in x['children'])      # T0 없는 Edge(T1 · LB 전용)는 Routing Down이 평소 상태
        def st():
            j = b['j'] = js(f.cli(ip, 'get edge-cluster status | json')); n = str(j.get('node_status')); b['no'] = no = not t0 and n == 'Up (Routing Down)'
            if no: add('info', 'Edge', x['name'], 'Routing Down: this Edge has no T0', x['id'], 'cl', 'Normal if this Edge is not meant to host a T0. Otherwise check the placement')
            elif n != 'Up': add('bad', 'Edge', x['name'], 'Edge node status %s' % n, x['id'], 'cl')
            for k, v in (j.get('service_status') or {}).items():
                if v != 'Up' and not (no and k == 'routing_status'): add('bad', 'Edge', x['name'], '%s %s' % (k, v), x['id'], 'cl')
            return n
        def peers():
            j, no, ps, n, up = b['j'], b['no'], set(), 0, 0
            for p in j.get('peers', []):
                for s in p.get('sessions', []):
                    n += 1; up += s.get('state') == 'Up'
                    if s.get('state') == 'Concat Path Down' and no: ps.add(str(s.get('remote_ip')))
                    elif s.get('state') != 'Up': add('bad', 'Edge', x['name'], 'Peer Edge %s channel %s' % (s.get('remote_ip'), s.get('state')), x['id'], 'cl')
            if ps: add('warn', 'Edge', x['name'], 'Peer Edge %s channel Concat Path Down' % ', '.join(sorted(ps)), x['id'], 'cl', 'Appears together with Routing Down on an Edge without a T0. Confirm that BFD sessions and T1 Active/Standby are normal')
            return '%d of %d up' % (up, n)
        def bfd():
            l = js(f.cli(ip, 'get bfd-sessions | json'))
            for z in l:
                if z.get('state') != 'up': add('bad', 'BFD', x['name'], '%s → %s %s (%s)' % (z.get('local_address'), z.get('remote_address'), z.get('state'), z.get('diag')), x['id'], 'bfd')
            return '%d of %d up' % (sum(z.get('state') == 'up' for z in l), len(l))
        def core():
            g, c0 = f.sample(x); time.sleep(2); _, c1 = f.sample(x); b['g'] = g; b['d'] = {k[2:]: c1[k] - v for k, v in c0.items() if k.endswith('Drop pps') and k in c1}
            dc, at = f.dpcores(ip); c = {'DPDK core %s' % k: v for k, v in dc.items()}
            if not c: raise RuntimeError('No core values were returned')
            for k, v in c.items():
                if v >= 80: add('bad', 'Edge', x['name'], '%s: %.0f%%' % (k, v), x['id'], 'perf', 'One high core means a single large flow')
            return 'Highest %.0f%% of %d DPDK cores' % (max(c.values()), len(c))
        def drop():
            d = b['d']
            for k, v in d.items():
                if v > 0: add('bad', 'Edge', x['name'], '%s: +%d during the few seconds of the check' % (k.replace(' pps', ''), v), x['id'], 'ports')
            return '+%d in 2 s' % sum(d.values())
        def half():
            h = {k: v for k, v in b['g'].items() if k.startswith('GFW half-open')}
            for k, v in h.items():
                if v >= 1000: add('warn', 'GFW', x['name'], '%s: %d' % (k, v), x['id'], '', 'Many connections without a SYN response. Check the source IP in Session Search')
            return 'Highest %d' % max(h.values()) if h else 'No gateway firewall interfaces'
        def pool():
            r = V.mempool(f, x)['rows']
            for m in r:
                if m[3] >= 85: add('warn', 'Edge', x['name'], 'Memory pool %s %.0f%%' % (m[0], m[3]), x['id'], 'pool')
            return 'Highest %.0f%% of %d pools' % (max(m[3] for m in r), len(r)) if r else ''
        def disk():
            mx = []
            for l in f.cli(ip, 'get filesystem-stats').splitlines():
                m = re.search(r'(\d+)%\s+(\S+)$', l)
                if m:
                    mx.append((int(m.group(1)), m.group(2)))
                    if int(m.group(1)) >= 80: add('warn', 'Edge', x['name'], 'Disk %s %s%%' % (m.group(2), m.group(1)), x['id'], 'fs')
            return 'Highest %d%% (%s)' % max(mx) if mx else ''
        def plink():
            # 전송 노드 스위치에 연결된 포트만 판정한다. 쓰지 않는 vNIC는 평소에도 Down이다
            tn = f.nsx.get('/api/v1/transport-nodes/%s' % x['node'])
            used = {q.get('device_name') for h in (tn.get('host_switch_spec') or {}).get('host_switches', []) for q in h.get('pnics', [])}
            rows = V.eports(f, x)['rows']; lk = lambda r: str(r[1].get('v') if isinstance(r[1], dict) else r[1]).lower(); u = [r for r in rows if r[0] in used]
            for r in u:
                if lk(r) != 'up': add('bad', 'Edge', x['name'], '%s link %s (connected to the NSX switch)' % (r[0], lk(r)), x['id'], 'ports')
            return '%d of %d ports in use up' % (sum(lk(r) == 'up' for r in u), len(u)) + (', %d not used' % (len(rows) - len(u)) if len(rows) > len(u) else '')
        if W('e.node'): item(o, 'Node and services', 'Up', st, 'cl')
        if W('e.node'): item(o, 'Physical port links', 'Ports in use up', plink, 'ports')
        if 'j' in b: item(o, 'Peer Edge channels', 'All up', peers, 'cl')
        if W('e.bfd'): item(o, 'BFD sessions', 'All up', bfd, 'bfd')
        if W('e.core'): item(o, 'DPDK cores', 'Below 80%', core, 'perf')
        if 'd' in b: item(o, 'Physical port drops', 'No increase', drop, 'ports'); item(o, 'Half-open connections', 'Below 1,000 per gateway', half)
        if W('e.mem'): item(o, 'Memory pools', 'Below 85%', pool, 'pool')
        if W('e.numa'): item(o, 'NUMA placement', 'Ports and cores on one node', lambda: nm('edge', x), 'numa')
        if W('e.disk'): item(o, 'Disk', 'Below 80%', disk, 'fs')
        nlb = [r for r in x['children'] if r['kind'] == 'lb' and r['ha'] == 'Active']
        def lbmany():      # LB가 많으면 명령 하나로 전체 상태를 본다
            for m in re.finditer(r'Display-Name\s*:\s*(.*\S)\s*\n\s*Enabled\s*:\s*(\S+)\s*\n\s*LB-State\s*:\s*(\S+)', f.cli(ip, 'get load-balancers status', timeout=180)):
                if m.group(2) == 'True' and m.group(3) != 'ready': add('bad', 'LB', m.group(1), 'LB status %s' % m.group(3), x['id'])
            names = {r['name'] for r in nlb}
            for s_, what, n in lbcache(f, names):
                if n[0] in names: add('bad', 'LB', n[0], '%s %s %s' % (what, n[1], s_), next((r['id'] for r in nlb if r['name'] == n[0]), ''), 'vs' if what == 'Virtual server' else 'hc')
            return '%d active load balancers' % len(nlb)
        def lbone(r):
            ps, vs = V.lb_pool(f, r)['rows'], V.lb_vs(f, r)['rows']
            I = lambda v: int(v) if str(v).isdigit() else None
            for p in ps:
                d = str(p[1]['v']).lower() not in ('up', 'disabled')
                if d or I(p[2]) is not None and I(p[3]) is not None and I(p[3]) < I(p[2]): add('bad' if d else 'warn', 'LB', r['name'], 'Pool %s %s: of %s members, %s are Up' % (p[0], p[1]['v'], p[2], p[3]), r['id'], 'hc')
            for v in vs:
                if str(v[3]['v']).lower() not in ('up', 'disabled'): add('bad', 'LB', r['name'], 'Virtual server %s %s' % (v[0], v[3]['v']), r['id'], 'vs')      # 관리자가 끈 것(DISABLED)은 장애가 아니다
            return 'Virtual servers %d of %d up, pools %d of %d up' % (sum(str(v[3]['v']).lower() == 'up' for v in vs), len(vs), sum(str(p[1]['v']).lower() == 'up' for p in ps), len(ps))
        def bgp(r):
            l = V.bgp_rows(f, ip, r['sr'])
            for z in l:
                if z[3] not in ('Established', 'Estab'): add('bad', 'BGP', x['name'], '%s → %s %s' % (r['name'], z[1], z[3]), r['id'], 'bgp')
            return '%d of %d established' % (sum(z[3] in ('Established', 'Estab') for z in l), len(l))
        for r in x['children']:
            if W('e.bgp') and r['kind'] == 'sr' and r['ha'] == 'Active' and 'T0' in r.get('rtype', ''): item(o, 'BGP ' + r['name'], 'All established', lambda r=r: bgp(r))
        if W('e.bgp') and not any(r['kind'] == 'sr' and r['ha'] == 'Active' and 'T0' in r.get('rtype', '') for r in x['children']): skip(o, 'BGP', 'No active Tier-0 on this Edge. BGP is checked on the Edge where the Tier-0 is active')
        if W('e.lb') and not nlb: skip(o, 'Load balancers', 'No active load balancer on this Edge')
        if not W('e.lb'): pass
        elif len(nlb) > 8: item(o, 'Load balancers', 'Ready, all members up', lbmany)
        else:
            for r in nlb: item(o, 'Load balancer ' + r['name'], 'All up', lambda r=r: lbone(r))
    def host(x):
        o = obj('Host', x['name'], x['id'])
        def con():
            if x.get('down'): add('bad', 'Hosts', x['name'], 'vCenter connection state %s' % x['down'], x['id'])
            if x.get('error'): raise RuntimeError(x['error'])
            return (x.get('down') or ('Connected' if x.get('mo') else 'Managed through NSX only')) + (syn() if x.get('mo') else '')
        if W('h.con') or x.get('error'): item(o, 'Connection', 'Connected', con)
        if x.get('error'): return
        def memvc():
            if x['mem'] >= 95: add('warn', 'Hosts', x['name'], 'Memory used %.0f%%' % x['mem'], x['id'])
            return 'Used %.0f%%' % x['mem'] + syn()
        if x.get('mem') and W('h.con'): item(o, 'Memory (vCenter)', 'Below 95%', memvc)
        if not any(map(W, ('h.tep', 'h.nic', 'h.drop', 'h.mem', 'h.dfw', 'h.numa'))): return
        if x.get('lazy'):
            try: f.load_host(x)      # 고른 호스트만 접속한다
            except Exception as e: x['nossh'] = str(e)
        if x.get('nossh'):
            req = [n for k, n in (('h.tep', 'TEP tunnels'), ('h.nic', 'NIC links'), ('h.drop', 'Drops'), ('h.numa', 'NUMA'), ('h.mem', 'Free memory'), ('h.dfw', 'DFW sessions')) if W(k) and not (x.get('nonsx') and k in ('h.tep', 'h.dfw'))]
            return skip(o, ', '.join(req), x['nossh']) if req else None
        run = lambda c: f.ssh('host', x['ip']).run(c); b = {}
        def tep():
            r = V.hbfd(f, x)['rows']
            for z in r:
                if z[2]['v'] != 'up': add('bad', 'TEP', x['name'], '%s → %s %s' % (z[0], z[1], z[2]['v']), x['id'], 'bfd')
            return '%d of %d tunnels up' % (sum(z[2]['v'] == 'up' for z in r), len(r))
        def nic():
            c = [l.split() for l in run('localcli network nic list').splitlines()[2:]]; c = [z for z in c if len(z) > 4]
            used = {n['name'] for n in x['children'] if n['kind'] == 'vmnic'}      # 스위치(vSwitch · VDS)에 업링크로 연결된 NIC. 쓰지 않는 NIC는 평소에도 Down이다
            u = [z for z in c if z[0] in used] if used else c
            for z in u:
                if z[4] != 'Up': add('bad', 'Hosts', x['name'], '%s link %s (uplink of a switch)' % (z[0], z[4]), x['id'], 'nic')
            return '%d of %d uplinks up' % (sum(z[4] == 'Up' for z in u), len(u)) + (', %d not used as uplinks' % (len(c) - len(u)) if len(c) > len(u) else '')
        cmd = ';'.join('echo @%s; vsish -e cat /net/pNics/%s/stats | grep -E "^ *(Rx|Tx) (Dropped|Errors|Missed Errors):"' % (n['name'], n['name']) for n in x['children'] if n['kind'] == 'vmnic')
        cmd += ';echo @@;' + ';'.join('echo "@%s"; vsish -e cat /net/portsets/%s/ports/%s/vmxnet3/rxSummary 2>/dev/null | grep -E "running out of buffers|1st ring is full"' % (n['id'], n['portset'], n['port']) for v in x['children'] if v['kind'] == 'vm' for n in v['children'])
        def snap():
            d, cur = {}, ''
            for l in run(cmd.strip(';')).splitlines():
                if l.startswith('@'): cur = l[1:]
                elif ':' in l: k, _, v = l.strip().rpartition(':'); d[(cur, k)] = int(v) if v.isdigit() else 0
            return d
        def drops(vn):
            if 'a' not in b: b['a'] = snap(); time.sleep(3); b['b'] = snap()
            t = 0
            for k, v in b['b'].items():
                n = f.idx.get(k[0]); isv = bool(n)
                if isv != vn: continue
                d = v - b['a'].get(k, v); t += max(0, d)
                if d > 0: add('warn', 'Hosts', x['name'], '%s: in 3 seconds %s +%d' % (('%s.%s' % (n['vm'], n['name'])) if n else k[0], k[1], d), n['id'] if n else x['id'])
            return '+%d in 3 s' % t
        def mem():
            s = run('vsish -e cat /memory/comprehensive'); m, t = re.search(r'Free:(\d+)', s), re.search(r'Physical memory estimate:(\d+)', s)
            if not (m and t): raise RuntimeError('No memory values were returned')
            p = 100 * int(m.group(1)) / int(t.group(1))
            if p < 5: add('warn', 'Hosts', x['name'], 'Free memory %.1f%%' % p, x['id'])
            return 'Free %.1f%%' % p
        def dfw():
            z = re.search(r'pfstatepl\s.*?maxObj =\s*(-?\d+).*?inUse =\s*(\d+)', run('vsipioctl getmeminfo'))
            if not z: raise RuntimeError('No DFW session values were returned')
            if int(z.group(1)) > 0 and int(z.group(2)) / int(z.group(1)) >= .8: add('bad', 'DFW', x['name'], 'DFW sessions %s / %s' % (z.group(2), z.group(1)), x['id'], 'vsip')
            return '%s of %s' % (z.group(2), z.group(1) if int(z.group(1)) > 0 else 'no limit')
        nsx = not x.get('nonsx')
        if nsx and W('h.tep'): item(o, 'TEP tunnels', 'All up', tep, 'bfd')
        if W('h.nic'): item(o, 'Physical NIC links', 'Uplink NICs up', nic, 'nic')
        if W('h.drop'): item(o, 'Physical NIC drops and errors', 'No increase', lambda: drops(False), 'nic'); item(o, 'VM vNIC receive buffers', 'No increase', lambda: drops(True))
        if W('h.numa'): item(o, 'NUMA placement', 'VM memory 80% or more local', lambda: nm('host', x), 'numa')
        if W('h.mem'): item(o, 'Free memory', '5% or more', mem)
        if nsx and W('h.dfw'): item(o, 'DFW sessions', 'Below 80% of the limit', dfw, 'vsip')
    sel = lambda k: [x for x in f.tree_[k] if x['id'] in ids]
    E, Hs = sel('edges'), sel('hosts')
    stop = getattr(f, 'hstop', None) or threading.Event(); f.hstop = stop; stop.clear()
    jobs = [z for k, z in (('n.mgr', ('NSX Manager', mgr, ())), ('n.alarm', ('NSX alarms', alarms, ())), ('n.vc', ('vCenter', vcs, ()))) if only and k in only] + [(e['name'], edge, (e,)) for e in E] + [(h['name'], host, (h,)) for h in Hs]
    prog['total'] = len(jobs)
    def go(n, fn, a):
        if a and stop.is_set(): skip(obj('Edge' if a[0]['kind'] == 'edge' else 'Host', n, a[0]['id']), 'All checks', 'Cancelled before this device was checked')
        else:
            with L: prog['now'].append(n)
            try: fn(*a)
            except Exception as e: add('unk', 'Check', n, str(e) or type(e).__name__, a[0]['id'] if a else '')
            with L: prog['now'].remove(n)
        with L: prog['n'] += 1
    with cf.ThreadPoolExecutor(3) as pa, cf.ThreadPoolExecutor(HPAR) as pd:      # 장비는 한 번에 HPAR대만 접속한다
        for z in [(pd if a else pa).submit(go, n, fn, a) for n, fn, a in jobs]: z.result()
    o = {'bad': 0, 'warn': 1, 'unk': 2, 'info': 3}; done = lambda k: sum(x['kind'] == k and any(i['sev'] != 'skip' or len(x['items']) > 1 for i in x['items']) for x in objs)
    ok = sorted('%s: %s %s' % (x['name'], i['check'], i['val']) for x in objs for i in x['items'] if i['sev'] == 'ok')
    return {'t': time.time(), 'find': sorted(out, key=lambda z: (o[z['sev']], z['cat'])), 'objs': objs, 'ok': ok, 'edges': done('Edge'), 'hosts': done('Host'), 'ne': len(f.tree_['edges']), 'nh': len(f.tree_['hosts']), 'ids': list(ids), 'checks': sorted(only or []), 'par': HPAR, 'cancelled': stop.is_set(), 'mgr': len(f.tree_['mgr'])}


_RN = {}
def rule_name(f, i):
    """방화벽 룰 번호 → NSX 의 룰 이름(10분 보관, 못 찾으면 빈 문자열)"""
    i = str(i or '').strip()
    if not i.isdigit() or i == '0': return ''
    k = (getattr(f, 'px', '') or str(getattr(f.nsx, 'host', '')), i)      # 룰 번호는 NSX Manager마다 따로다
    c = _RN.get(k)
    if c and c[1] > time.time(): return c[0]
    try: n = ((f.nsx.get('/policy/api/v1/search/query', params={'query': 'resource_type:Rule AND rule_id:%s' % i}).get('results') or [{}])[0]).get('display_name') or ''
    except Exception: n = ''
    _RN[k] = (n, time.time() + 600); return n

def name_rules(f, rows):
    ids = list(dict.fromkeys(str(s.get('rule') or '') for s in rows if s.get('rule')))[:40]
    with cf.ThreadPoolExecutor(4) as p: nm = dict(zip(ids, p.map(lambda i: rule_name(f, i), ids)))
    for s in rows: s['rule_name'] = nm.get(str(s.get('rule') or ''), '')
    return rows

def find_sessions(f, q):
    """모든 Active 게이트웨이 인터페이스와 모든 vNIC에서 한 번에 찾는다."""
    ip = ipq(q.get('ip'), 'IP address'); port = str(int(q['port'])) if q.get('port') else ''; seen, jobs = set(), []
    dev = set(q['ids'].split(',')) if q.get('ids') else None; scope = []; login = None
    if dev is None:      # 장비를 고르지 않으면 이 IP가 지나는 곳을 스스로 찾는다: VM이면 그 vNIC의 호스트, 그리고 Edge의 게이트웨이 방화벽
        t = f.topo(); z = t.locate(ip); dev = {e['id'] for e in f.tree_['edges'] if not e.get('error')}
        if z.get('hid'): dev.add(z['hid']); scope.append('VM %s (%s) on host %s: DFW of its vNIC' % (z.get('vm'), ip, z.get('host') or '?'))
        elif z.get('vm'):
            h = next((x for x in f.tree_['hosts'] if x['name'] == z.get('host') or x['id'] == getattr(f, 'px', '') + 'host:' + str(z.get('hostid') or '')), None)
            if h and (h.get('nossh') or h.get('error')): scope.append('VM %s runs on host %s. Its distributed firewall can be read after an ESX root login to that host' % (z.get('vm'), h['name'])); login = h['id']
            else: scope.append('VM %s uses this IP but its vNIC was not found on host %s' % (z.get('vm'), z.get('host') or '?'))
        else: scope.append('No VM in the inventory uses this IP, so DFW was not searched')
        if z.get('seg'): scope.append('Segment %s, gateway %s' % (z['seg'], z.get('gw_name') or '?'))
        scope.append('Gateway firewall (GFW) on the active interfaces of %d Edge(s)' % len([e for e in f.tree_['edges'] if not e.get('error')]))
    note = ''; own = {}
    for k in ('edges', 'hosts'):
        for d in f.tree_[k]:
            if d['id'] in dev:
                if d.get('lazy'):
                    try: f.load_host(d)
                    except Exception as e: note = '%s: %s' % (d['name'], e)
                for x in walk({'mgr': [], 'edges': [d], 'hosts': []}): own[x['id']] = 1
    gl = [x for x in walk(f.tree_) if x['id'] in own and x['kind'] == 'lif' and x.get('gfw') and x['ha'] == 'Active']; big = len(gl) > 80; gset = None
    if big:      # 게이트웨이가 많으면 이 IP가 지나는 게이트웨이만 확인한다
        t = f.topo(); z = t.locate(ip); gws = {g for g in [z.get('gw'), z.get('nat_gw')] + [(t.lbp.get(v.get('lb_service_path')) or {}).get('connectivity_path') for v in z.get('vs', [])] + [p for p in [(t.t0[0]['path'] if len(t.t0) == 1 else '')]] if g}
        for m in t.pool:
            if any(q.get('ip_address') == ip for q in m.get('members', [])): gws |= {(t.lbp.get(v.get('lb_service_path')) or {}).get('connectivity_path') for v in t.vs if v.get('pool_path') == m['path']}
        gws |= {t.t0of(g) for g in gws if g}; nm = {t.names.get(g, '') for g in gws if g}; gset = {x['id'] for x in gl if x['ptype'] in ('uplink', 'service') and (x['router'].split('-', 1)[-1] in nm or not nm and x['router'].startswith('SR-') and any(x['router'] == 'SR-' + q.get('display_name', '') for q in t.t0))}; gset = set(sorted(gset)[:80])
        note = 'Many gateways exist, so only those this IP passes (%s) were checked, %d interfaces' % (', '.join(sorted(n for n in nm if n)) or 'Tier-0', len(gset))
    if f.lazy:      # 호스트가 많으면 이 IP를 쓰는 VM의 호스트만 읽는다
        t = f.topo(); r = t.locate(ip); note = (note + '. ' if note else '') + 'DFW was searched only on the vNICs of %s' % r['vm'] if r.get('vm') else 'No VM uses this IP, so only the gateway firewall was searched'
    for x in walk(f.tree_):
        if x['id'] not in own: continue
        if f.lazy and x['kind'] == 'vnic' and x['id'] != r.get('vnic'): continue
        if big and x['kind'] == 'lif' and x['id'] not in gset: continue
        if x['kind'] == 'lif' and x.get('gfw') and x['ha'] == 'Active': jobs.append((x, 'GFW', '%s / %s / %s' % (x['edge_name'], x['router'], x['name'])))
        if x['kind'] == 'vnic' and x.get('filter'): jobs.append((x, 'DFW', '%s / %s.%s' % (x['host_name'], x['vm'], x['name'])))
    rows, errs = [], []
    with cf.ThreadPoolExecutor(4) as p:
        for (x, t, n), r in [(j, p.submit(f.sessions, j[0])) for j in jobs]:
            try:
                for s in r.result():
                    if ip not in (s['src'].rsplit(':', 1)[0], s['dst'].rsplit(':', 1)[0]): continue
                    if port and port not in (s['src'].rsplit(':', 1)[-1], s['dst'].rsplit(':', 1)[-1]): continue
                    k = (t, n if t == 'DFW' else x['edge'] + x['lif'], s['proto'], s['src'], s['dst'], s['dir'])
                    if k not in seen: seen.add(k); s.pop('raw', None); rows.append(dict(s, where=t, at=n, id=x['id']))
            except Exception as e: errs.append('%s: %s' % (n, e))
    name_rules(f, rows)
    why = ''
    if not rows:
        why = ('No point to search: this IP is not a VM on an NSX segment and no Edge has a gateway firewall interface for it.' if not jobs else
               'No connection with this address exists right now at the %d points searched. Firewall tables hold only current connections: start the traffic and search again, or turn on repeated search.' % len(jobs))
    return {'rows': rows[:2000], 'total': len(rows), 'points': len(jobs), 'errors': errs + ([note] if note else []), 'scope': scope, 'why': why, 'login': login, 'where': sorted({n for _, _, n in jobs})[:50]}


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
                if n: r.update(vnic=n['id'], filter=bool(n.get('filter')), hid=getattr(self.f, 'px', '') + 'host:' + (m.get('host_id') or ''), uplinks=self.uplinks(m.get('host_id'), n['portset']))
                break
        best = None
        for n, s in self.nets:
                if a in n and (not best or n.prefixlen > best[0]): best = (n.prefixlen, s)
        if best: r.update(seg=best[1].get('display_name'), gw=best[1].get('connectivity_path', ''), gw_name=self.names.get(best[1].get('connectivity_path', ''), ''), gwmac='02:50:56:56:44:52')
        return r

    def uplinks(self, hostid, ps):
        h = self.f.idx.get(getattr(self.f, 'px', '') + 'host:' + (hostid or '')); return [x['id'] for x in (h or {}).get('children', []) if x['kind'] == 'vmnic' and x['portset'] == ps]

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
    src, dst = ipq(q.get('src'), 'Source IP'), ipq(q.get('dst'), 'Destination IP'); proto = q.get('proto') or 'tcp'; port = int(q['port']) if q.get('port') else 0
    if proto not in ('tcp', 'udp', 'icmp') or not 0 <= port <= 65535: raise ValueError('Invalid protocol or port')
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
        if X.get('power') != 'VM_RUNNING': add('bad', who, 'VM %s power state %s' % (X['vm'], X.get('power')))
        else: add('ok', who, 'Found VM %s, powered on, on host %s, %s' % (X['vm'], X.get('host'), ('connected to segment %s' % X['seg']) if X.get('seg') else 'segment not identified: no NSX segment has a gateway subnet that contains this IP'), X.get('vnic', ''))
        if X.get('vnic'):
            x = f.idx[X['vnic']]
            if X['filter']:
                jobs.append(bg.submit(dfw, x, who)); pt(x['id'] + '#pre', e); pt(x['id'] + '#post', e)
            else: add('warn', who + ' DFW', 'No DFW filter (in the Exclusion List or not on an NSX segment)', x['id']); pt(x['id'], e)
        else:
            h = f.idx.get(getattr(f, 'px', '') + 'host:' + (X.get('hostid') or '')) or {}
            add('info' if h.get('nossh') else 'unk', who, 'The vNIC and DFW were not checked: ' + h['nossh'] if h.get('nossh') else 'The vNIC was not found on the host. Sync the inventory', h.get('id', '') if h.get('nossh') else '')
    def dfw(x, who):
                try:
                    o = f.ssh('host', x['host']).run('vsipioctl getfilterstat -f %s' % x['filter']); a = [int(z) for z in re.search(r'v4 drop:\s*(\d+)\s+(\d+)', o).groups()]; time.sleep(2)
                    b = [int(z) for z in re.search(r'v4 drop:\s*(\d+)\s+(\d+)', f.ssh('host', x['host']).run('vsipioctl getfilterstat -f %s' % x['filter'])).groups()]; d = sum(b) - sum(a)
                    if d: add('warn', who + ' DFW', 'DFW dropped %d packets on this vNIC during the 2-second check. Traffic is being blocked now. Select View to see the rules applied to this vNIC' % d, x['id'], 'rules')
                    elif sum(b): add('info', who + ' DFW', 'No DFW drop during the 2-second check. Earlier, DFW dropped %d packets on this vNIC (counter Rx %d, Tx %d, since the filter was created). It is not known which traffic was dropped or when. Select View to see the rules' % (sum(b), b[0], b[1]), x['id'], 'rules')
                    else: add('ok', who + ' DFW', 'DFW has dropped no packet on this vNIC (2-second check and total counter are 0)', x['id'], 'rules')
                except Exception as ex: add('unk', who + ' DFW', str(ex))
    T0 = t.t0of(A.get('gw')) or t.t0of(B0.get('gw')) or t.t0of(B0.get('nat_gw')) or next((t.t0of((next((s for s in t.lbs if s['path'] == v.get('lb_service_path')), {})).get('connectivity_path', '')) for v in B0.get('vs', [])), '')
    if not T0 and len(t.t0) == 1: T0 = t.t0[0]['path']
    def north(e, gw, out=False):
        """T0와 T1을 지나는 구간. 밖에서 들어오면 T0 → T1, 안에서 나가면 T1 → T0 순서다"""
        z = t.t0of(gw) or T0; u = t.lifs(z, ('uplink',))
        def p0():
            if u: hop('T0', t.names.get(z, z), '%s Active: %s' % (u[0]['edge_name'], ', '.join(x['name'] for x in u)), [x['id'] for x in u], e); [pt(x['id'], e) for x in u]
            elif z: add('unk', 'T0', 'No active uplink found for %s' % t.names.get(z, z))
        def p1():
            if gw and '/tier-1s/' in gw:
                l = t.lifs(gw, ('uplink',))
                if l: hop('T1', t.names.get(gw), 'Active %s' % l[0]['edge_name'], [x['id'] for x in l], e); [pt(x['id'], e) for x in l]; gfw(l[0], e)
                else: hop('T1', t.names.get(gw), 'Distributed routing (no SR)', (), e)
        (p1(), p0()) if out else (p0(), p1())
        for x in u: gfw(x, e)
    done = set()
    def gfw(x, e):
        if not x.get('gfw') or (x['id'], e) in done: return
        done.add((x['id'], e)); jobs.append(bg.submit(gfw1, x, e))
    def gfw1(x, e):
        ips = re.findall(r'host (\S+)', e); pr = re.search(r'\b(tcp|udp|icmp)\b', e); po = re.search(r'port (\d+)', e)
        try:
            n = [s for s in f.sessions(x) if all(i in (s['src'].rsplit(':', 1)[0], s['dst'].rsplit(':', 1)[0]) for i in ips) and (not pr or pr.group(1) in str(s.get('proto', '')).lower()) and (not po or po.group(1) in (s['src'].rsplit(':', 1)[-1], s['dst'].rsplit(':', 1)[-1]))]      # 같은 두 주소 사이의 다른 서비스 세션은 세지 않는다; st = sorted({s['state'] for s in n if s['state']})
            half = [s for s in n if re.search(r'SYN_SENT|SYN_RCVD|SYN', s['state'])]
            add('warn' if half else 'ok' if n else 'info', 'GFW sessions %s / %s' % (x['router'], x['name']), '%d%s' % (len(n), ' — ' + ', '.join(st[:4]) if st else '') if n else 'No session for these addresses now (no traffic, or it does not reach this point)', x['id'], 'ses')
        except Exception as ex: add('unk', 'GFW sessions %s' % x['name'], str(ex))
    hop('src', A.get('vm') or src, '%s%s' % (src, ' · ' + A['seg'] if A.get('seg') else ' · Outside NSX' if not A.get('vm') else ''), [A.get('vnic')], leg)
    if not A.get('vm') and not A.get('seg'): add('info', 'Source', '%s appears to be outside NSX' % src)
    endpoint(A, 'Source', leg)
    for u in A.get('uplinks', [])[:2]: pt(u, leg)
    B = B0; ext = not A.get('gw')
    if A.get('gw') and '/tier-1s/' in A['gw'] and (B.get('dnat') or B.get('vs')): hop('T1', t.names.get(A['gw'], A['gw']), 'Gateway of %s (distributed routing on the source host)' % (A.get('seg') or src), (), leg)
    if B.get('dnat'):
        new = B['dnat'].split('/')[0]
        if ext: north(leg, B['nat_gw'])
        hop('nat', 'DNAT ' + (B.get('nat_rule') or ''), '%s → %s on %s' % (final, new, t.names.get(B['nat_gw'], '') or '?'), (), leg); add('ok', 'DNAT', '%s → %s (%s, %s)' % (final, new, B.get('nat_rule'), t.names.get(B['nat_gw'], '')))
        final = new; leg = flt(src, final); B = t.locate(final); ext = False
    if B.get('vs'):
        def pin(p, L):      # 포트 범위(8000-8010)도 확인한다
            for q in L:
                a, _, b = str(q).partition('-')
                if a.isdigit() and int(a) <= int(p) <= int(b or a): return True
            return False
        v = next((x for x in B['vs'] if not port or pin(port, x.get('ports', []))), None)
        if not v:
            add('bad', 'LB', '%s is a load balancer VIP, but no virtual server listens on port %s (ports present: %s)' % (final, port, ', '.join(p for x in B['vs'] for p in x.get('ports', [])) or 'none'))
            hop('dst', final, 'VIP · no virtual server on port %s' % port, (), leg); return finish(f, t, hops, chk, pts, A, jobs, bg)
        else:
            s = next((x for x in t.lbs if x['path'] == v.get('lb_service_path')), {}); gw = s.get('connectivity_path', '')
            if ext: north(leg, gw if t.t0of(gw) else B.get('gw') or t.arm(gw) or gw)      # VIP 세그먼트가 다른 게이트웨이에 있으면 그 게이트웨이를 지난다
            lbx = [x for x in walk(f.tree_) if x['kind'] == 'lb' and x['ha'] == 'Active' and x['name'] == s.get('display_name')]; svc = t.lifs(gw, ('service',)) or t.lifs(gw, ('uplink',))
            hop('LB', 'LB ' + v.get('display_name', ''), 'VIP %s:%s%s' % (final, ','.join(v.get('ports', [])), ' · Active %s' % lbx[0]['edge'] if lbx else ''), [x['id'] for x in lbx + svc], leg); [pt(x['id'], leg) for x in svc]; [gfw(x, leg) for x in svc]
            if not v.get('enabled', True): add('warn', 'LB', 'The NSX virtual server is disabled. The connection can still work if another LB (such as Avi) serves the same VIP')
            po = next((x for x in t.pool if x['path'] == v.get('pool_path')), {}); hc = {}
            for x in lbx:
                try:
                    hc.update({r[0]: r for r in V.lb_hc(f, x)['rows']})
                    for r in V.lb_vs(f, x)['rows']:
                        if r[0] == v.get('display_name'): add('ok' if str(r[3]['v']).lower() == 'up' else 'bad', 'LB virtual server', '%s %s' % (r[0], r[3]['v']), x['id'], 'vs')
                except Exception as ex: add('unk', 'LB', str(ex))
            for m in po.get('members', [])[:16]:
                mp = int(m.get('port') or port or 0); r = hc.get('%s:%s' % (m['ip_address'], mp)); st = r[2]['v'] if r else 'No health check information'
                add('ok' if st == 'up' else 'bad' if r else 'unk', 'Pool member', '%s:%s %s%s' % (m['ip_address'], mp, st, ' — ' + r[7] if r and st != 'up' else ''), lbx[0]['id'] if lbx else '', 'hc')
                M = t.locate(m['ip_address']); e2 = 'host %s and tcp port %d' % (m['ip_address'], mp) if mp else 'host %s' % m['ip_address']
                hop('dst', M.get('vm') or m['ip_address'], '%s:%s · %s' % (m['ip_address'], mp, M.get('host', '?')), [M.get('vnic')], e2); pt(svc[0]['id'] if svc else '', e2); endpoint(M, 'Pool member %s' % (M.get('vm') or m['ip_address']), e2)
            if not po.get('members'): add('unk', 'LB Pool', 'No static members (Group members or no pool)')
            add('info', 'LB', 'LB changes the addresses, so the client side and server side have separate filters')
            return finish(f, t, hops, chk, pts, A, jobs, bg)
    if B.get('seg') or B.get('vm'):
        g1, g2 = A.get('gw'), B.get('gw')
        if A.get('seg') and A.get('seg') == B.get('seg'): hop('sw', B['seg'], 'Same segment · L2', (), leg)
        elif ext and g2: north(leg, g2)
        elif g1 and not g2: north(leg, g1, True)
        elif g1 and g1 == g2: hop('T1' if '/tier-1s/' in g1 else 'T0', t.names.get(g1), 'Same gateway · distributed routing on the host', (), leg)
        elif g1 and g2:
            for g in (g1, g2):
                l = t.lifs(g, ('uplink',)) if '/tier-1s/' in g else []; hop('T1' if '/tier-1s/' in g else 'T0', t.names.get(g), 'Active %s' % l[0]['edge_name'] if l else 'Distributed routing', [x['id'] for x in l], leg); [pt(x['id'], leg) for x in l]; [gfw(x, leg) for x in l]
        hop('dst', B.get('vm') or final, '%s · %s' % (final, B.get('seg') or 'Physical / non-NSX'), [B.get('vnic')], leg)
        if not B.get('vm'): add('warn', 'Destination', 'The address is in segment %s but no VM has this IP' % B.get('seg'))
        endpoint(B, 'Destination', leg)
        for u in B.get('uplinks', [])[:2]: pt(u, leg)
    else:
        if not B.get('dnat') and A.get('gw'): north(leg, A['gw'], True)
        hop('dst', final, 'Outside NSX', (), leg); add('info', 'Destination', ('%s after DNAT is not an NSX VM or VIP. If it is a VIP of another LB such as Avi, continue on that device' if B0.get('dnat') else '%s does not exist in NSX. Check the physical network beyond the T0 uplink') % final)
        snat = [n for n in t.nat if n.get('enabled', True) and n.get('action') == 'SNAT' and n.get('source_network') and inside(src, n['source_network'])]
        for n in snat: add('info', 'SNAT', '%s → %s (%s). The translated address is seen on the T0 uplink' % (src, n.get('translated_network'), n.get('display_name')))
    return finish(f, t, hops, chk, pts, A, jobs, bg)


def inside(ip, net):
    try: return ipa.ip_address(ip) in ipa.ip_network(net, False)
    except ValueError: return False


def finish(f, t, hops, chk, pts, A, jobs, bg):
    for j in jobs: j.result()
    bg.shutdown()
    own = {f.idx[i.split('#')[0]].get('edge') or f.idx[i.split('#')[0]].get('host') for i, _ in pts if i.split('#')[0] in f.idx}
    for e in f.tree_['edges'] + f.tree_['hosts']:
        if e.get('error') and e.get('ip') in own: chk.append({'sev': 'unk', 'name': e['name'], 'msg': e['error'], 'id': '', 'view': ''})
    mg = {}
    for i, e in pts:
        if e not in mg.setdefault(i, []): mg[i].append(e)
    pts = [(i, v[0] if len(v) == 1 else ' or '.join('(%s)' % z for z in v)) for i, v in mg.items()]
    def nm(i): x = f.idx[i.split('#')[0]]; s = i.partition('#')[2]; return ('%s / %s / %s' % (x['edge_name'], x['router'], x['name']) if x['kind'] == 'lif' else '%s.%s%s' % (x['vm'], x['name'], {'pre': ' (before DFW)', 'post': ' (after DFW)'}.get(s, '')) if x['kind'] == 'vnic' else '%s / %s' % (x.get('host_name'), x['name']))
    o = {'bad': 0, 'warn': 1, 'unk': 2, 'info': 3, 'ok': 4}
    return {'hops': hops, 'checks': sorted(chk, key=lambda c: o[c['sev']]), 'points': [{'id': i, 'expr': e, 'name': nm(i)} for i, e in pts], 'trace': bool(A.get('port'))}


def tep_mtu(f, size, src=None, dst=None):
    size = int(size)
    if not 500 <= size <= 8972: raise ValueError('The size must be 500 to 8972')
    ep, jobs = {}, []
    for h in f.tree_['hosts']:
        if h.get('error') or h.get('nossh') or h.get('lazy') and not src: continue
        if src and h['id'] not in src and h['id'] not in (dst or ()): continue
        if h.get('lazy'): f.load_host(h)
        for l in f.ssh('host', h['ip']).run('esxcfg-vmknic -l').splitlines():
            m = re.match(r'(vmk\d+)\s.*IPv4\s+(\d+\.\d+\.\d+\.\d+)\s.*\s(\d{4})\s+\d+\s+true\s+\S+\s+vxlan', l)
            if m: ep.setdefault(h['name'], []).append((h['ip'], m.group(1), m.group(2), int(m.group(3))))
    edges = {}
    for e in f.tree_['edges']:
        if e.get('error') or dst and e['id'] not in dst: continue
        for t in js(f.cli(e['ip'], 'get tunnel-ports | json')): edges[t.get('local-vtep-ip')] = e['name']
    tg = [(x[2], n) for n, v in ep.items() for x in v] + [(i, n) for i, n in edges.items() if i]
    sn = {h['name'] for h in f.tree_['hosts'] if not src or h['id'] in src}; dn_ = {x['name'] for k in ('hosts', 'edges') for x in f.tree_[k] if not dst or x['id'] in dst}
    for n, v in ep.items():
        if n not in sn: continue
        for ip, vmk, a, mtu in v: jobs += [(n, ip, vmk, a, mtu, d, dn) for d, dn in tg if d != a and dn != n and dn in dn_]
    def one(j):
        n, ip, vmk, a, mtu, d, dn = j; o = f.ssh('host', ip).run('vmkping ++netstack=vxlan -d -s %d -c 3 -i 0.2 -W 1 -I %s %s 2>&1' % (size, vmk, d), timeout=20); m = re.search(r'(\d+) packets transmitted, (\d+) packets received', o); r = re.search(r'min/avg/max = \S+?/([\d.]+)', o); good = m and m.group(1) == m.group(2)
        return [n, vmk, a, dn, d, mtu, {'!': 'ok' if good else 'bad', 'v': 'Pass' if good else 'Failed'}, float(r.group(1)) if r else '', '' if good else (re.search(r'(Message too long|.*error.*)', o) or [m.group(0) if m else o.strip()[:80]])[0]]
    if not ep: raise ValueError('ESX root login is required on a source host. Select Run again and log in when asked')
    if not jobs: raise ValueError('No TEP pairs to test for this selection')
    if len(jobs) > 400: raise ValueError('Too many combinations (%d)' % len(jobs))
    with cf.ThreadPoolExecutor(4) as p: rows = list(p.map(one, jobs))
    rows.sort(key=lambda r: r[6]['!'] == 'ok')
    return V.T(['Hosts', 'vmk', 'Source TEP', 'Peer', 'Destination TEP', 'vmk MTU', 'Result', 'Avg RTT (ms)', 'Error'], rows, (5, 7), 'ICMP data %d bytes + headers 28 bytes = %d bytes, DF set. The direction that starts at Edge TEPs is not tested' % (size, size + 28))


TFC = {'PHYS': 'Physical NIC', 'LR': 'Router (Tier-0/Tier-1)', 'LS': 'Segment', 'DFW': 'Distributed Firewall', 'EDGE_FW': 'Gateway Firewall', 'FW_BRIDGE': 'Bridge firewall', 'BRIDGE': 'Bridge', 'EDGE_TUNNEL': 'Edge tunnel', 'EDGE_HOSTSWITCH': 'Edge switch', 'LB': 'Load balancer', 'NAT': 'NAT', 'IPSEC': 'IPsec VPN', 'SPOOFGUARD': 'SpoofGuard', 'SERVICE_INSERTION': 'Service insertion', 'DLB': 'Distributed load balancer', 'VMC': 'VMC', 'ROUTE': 'Route lookup', 'L2VPN': 'L2 VPN', 'ARP': 'ARP', 'IDFW': 'Identity firewall'}


def traceflow(f, q):
    src, dst = ipq(q.get('src'), 'Source IP'), ipq(q.get('dst'), 'Destination IP'); t = f.topo(); A, B = t.locate(src), t.locate(dst); proto = q.get('proto', 'tcp')
    if not A.get('port'): raise ValueError('The source IP must belong to a VM on an NSX segment')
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
    rows = []; RN = {}
    def rule(i):                                  # 방화벽 룰 번호 → 이름(NSX 검색, 못 찾으면 번호만)
        if i not in RN:
            RN[i] = rule_name(f, i)
        return 'Rule %s%s' % (i, ' "%s"' % RN[i] if RN[i] else '')
    for n, x in enumerate(o, 1):
        k = x.get('resource_type', '').replace('TraceflowObservation', '').replace('Policy', ''); ct = x.get('component_type') or ''
        rows.append([n, {'!': 'bad' if 'Dropped' in k else 'ok' if 'Delivered' in k else '', 'v': k}, x.get('transport_node_name'), TFC.get(ct, ct.replace('_', ' ').title() if ct else ''), x.get('component_name', ''), x.get('reason') or x.get('arp_fail_reason') or (rule(x['acl_rule_id']) if x.get('acl_rule_id') else '')])
    v = V.T(['Order', 'Result', 'Node', 'Component', 'Name', 'Reason · Rule'], rows, (0,), 'This is a test packet created by NSX, not real traffic')
    d = [r for r in rows if r[1]['!'] == 'bad']; g = [r for r in rows if r[1]['!'] == 'ok']; last = rows[-1] if rows else None
    vip = B.get('vs') or (B.get('dnat') and t.vsip.get(str(B['dnat']).split('/')[0])); lb = bool(vip)
    if d: v['verdict'] = {'sev': 'bad', 'msg': 'Dropped at %s, %s %s: %s' % (d[0][2], d[0][3], d[0][4], d[0][5])}
    elif lb: v['verdict'] = {'sev': 'warn', 'msg': 'Reached the load balancer of VIP %s%s. Traceflow stops there: the load balancer opens its own connection to a pool member, which this test does not follow. To see the rest, capture packets at the pool member.' % (dst, (' (last step %s, %s)' % (last[2], last[3])) if last else '')}
    elif g: v['verdict'] = {'sev': 'ok', 'msg': 'Delivered to %s%s' % (B.get('vm') or dst, (' on %s' % g[-1][2]) if g[-1][2] else '')}
    else: v['verdict'] = {'sev': 'unk', 'msg': 'Neither delivery nor drop was observed%s. The packet may have left NSX (for example to a physical router) where Traceflow cannot follow it.' % ((' (last step %s, %s)' % (last[2], last[3])) if last else '')}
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
        if s['syn'] is not None and s['sa'] is None and not s['rst']: p.append('No SYN response')
        if s['synret']: p.append('SYN retrans %d' % s['synret'])
        if s['ret']: p.append('Retrans %d' % s['ret'])
        if s['rst']: p.append('RST %d (%s)' % (s['rst'], s['rstby']))
        if s['zero']: p.append('Zero Window %d' % s['zero'])
        rows.append(['%s:%s' % c, '%s:%s' % d, s['n'], s['by'], round(s['t1'] - s['t0'], 3), round((s['sa'] - s['syn']) * 1000, 2) if s['syn'] is not None and s['sa'] is not None else '', {'!': 'bad', 'v': ', '.join(p)} if p else ''])
    rows.sort(key=lambda r: (not r[6], -r[2])); bad = sum(1 for r in rows if r[6])
    return V.T(['Client', 'Server', 'Packets', 'Bytes', 'Duration (s)', 'SYN→SYN/ACK(ms)', 'Issues'], rows[:500], (2, 3, 4, 5), 'Of %d TCP flows, %d show issues. Retransmissions count data captured again with the same sequence, so points such as an uplink where the same packet passes twice can show more than the actual number' % (len(rows), bad))
