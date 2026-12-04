"""NUMA 배치 — ESX 호스트와 Edge(Bare Metal 포함). 조회 명령만 쓰고 hostd를 거치지 않는다."""
import re
DEF = ('LocalityWeightActionAffinity', 'LocalityWeightMem', 'MigThreshold', 'MigImbalanceThreshold', 'MinMigInterval', 'RebalanceEnable', 'PageMigEnable', 'MonMigEnable', 'PreferHT')
CMD = 'echo @v; vmware -v; echo @cpu; vsish -e cat /hardware/cpu/cpuInfo; echo @nl; vsish -e ls /memory/nodeList; echo @pn; sched-stats -t numa-pnode; echo @cl; sched-stats -t numa-clients; echo @cn; sched-stats -t numa-cnode; echo @mg; sched-stats -t numa-migration; echo @vm; localcli vm process list; echo @pw; vsish -e get /power/currentPolicy 2>/dev/null; echo @lat; sched-stats -t numa-latency 2>/dev/null | head -n 40; echo @vx; localcli vm process list | sed -n "s/^ *Config File: //p" | while IFS= read -r f; do echo "#$f"; grep -E "^(displayName|numvcpus|cpuid[.]coresPerSocket|numa[.](nodeAffinity|vcpu[.]|preferHT)|sched[.]cpu[.](affinity|latencySensitivity)|sched[.]mem[.]affinity|vcpu[.]hotadd) " "$f" 2>/dev/null; d=${f%%/*}; echo "~$(grep -h "numaHost:.*VCPUs" "$d"/vmware.log "$d"/vmware-*.log 2>/dev/null | tail -n 1 | sed "s/.*numaHost: //")"; done; echo @cf; for o in %s; do echo "=$o"; vsish -e get /config/Numa/intOpts/$o 2>/dev/null | grep -E "Current|Default|reboot"; done; echo @nic; ' % ' '.join(DEF)
V = lambda s, v: {'!': s, 'v': v}
gb = lambda kb: round(kb / 1048576, 1)


def rows(t, n):
    return [w for w in (l.split() for l in t.splitlines()) if len(w) >= n and re.match(r'-?[\d.]+$', w[-1])]


def host_parse(o):
    P = {}
    for m in re.finditer(r'^@(\w+)\n(.*?)(?=^@\w+\n|\Z)', o, re.M | re.S): P[m.group(1)] = m.group(2)
    g = lambda k: P.get(k, ''); c = lambda k: int((re.search(k + r':(\d+)', g('cpu')) or [0, 0])[1])
    nodes = [dict(zip(('id', 'used', 'idle', 'ent', 'owed', 'load', 'vcpu', 'free', 'total'), map(int, w[:9]))) for w in rows(g('pn'), 9) if w[0].isdigit()]
    n = len(nodes) or len(re.findall(r'^\d+', g('nl'), re.M)); names, cur = {}, ''
    for l in g('vm').splitlines():
        if l and not l.startswith(' '): cur = l.rstrip(':').strip()
        m = re.search(r'VMX Cartel ID:\s*(\d+)', l); d = re.search(r'Display Name:\s*(.+)', l)
        if d: cur = d.group(1).strip()
        if m: names['vm.' + m.group(1)] = cur
        if d:
            for k in [k for k, v in names.items() if v == l]: names[k] = cur
    vms = {}
    for w in rows(g('cl'), 10):
        if not w[0].startswith('vm.'): continue
        v = vms.setdefault(w[0], {'name': names.get(w[0], w[0]), 'home': [], 'w': 0, 'loc': 0, 'rem': 0, 'cum': [], 'mig': 0, 'lmig': 0, 'nodes': {}})
        v['home'].append(int(w[3])); v['w'] += int(w[5]); v['loc'] += int(w[6]); v['rem'] += int(w[7]); v['cum'].append(int(w[9]))
    for w in rows(g('mg'), 8):
        if w[0] in vms:
            v = vms[w[0]]; z = lambda i: int(w[i]) if len(w) > i and w[i].isdigit() else 0
            v['mig'] += z(7); v['lmig'] += z(5); v['bal'] = v.get('bal', 0) + z(3); v['load'] = v.get('load', 0) + z(4); v['ltm'] = v.get('ltm', 0) + z(6); v['lswap'] = v.get('lswap', 0) + z(10); v['loadswap'] = v.get('loadswap', 0) + z(9)
    for w in rows(g('cn'), 8):
        if w[0] in vms and re.match(r'\d+$', w[3]): vms[w[0]]['nodes'][int(w[3])] = vms[w[0]]['nodes'].get(int(w[3]), 0) + float(w[5])
    cf = []
    for m in re.finditer(r'^=(\w+)\n(.*?)(?=^=|\Z)', g('cf'), re.M | re.S):
        a, b = re.search(r'Current value:\s*(-?\d+)', m.group(2)), re.search(r'Default value:\s*(-?\d+)', m.group(2))
        rb = re.search(r'requires reboot:\s*(\d)', m.group(2))
        if a and b: cf.append([m.group(1), a.group(1), b.group(1), ('Yes' if rb.group(1) == '1' else 'No') if rb else ''])
    nic = []
    for m in re.finditer(r'^#(\w+)\n(.*?)(?=^#\w+\n|\Z)', g('nic'), re.M | re.S):
        z = re.search(r'Device NUMA Node:\s*(\d+)', m.group(2)); z = int(z.group(1)) if z else None; nic.append((m.group(1), None if z is None or z >= 4294967295 else z, 'Up' if re.search(r'Link (?:Up|Status)\s*:\s*(?:1|Up|true)', m.group(2), re.I) else ''))
    pw = re.search(r'Long name:\s*(.+)', g('pw'))
    vx, cur = {}, None
    for l in g('vx').splitlines():
        if l.startswith('#'): cur = vx.setdefault(l[1:].strip(), {}); continue
        if l.startswith('~'):
            if cur is not None and l[1:].strip(): cur['_vnuma'] = l[1:].strip()
            continue
        k, _, v = l.partition('=')
        if cur is not None and v: cur[k.strip()] = v.strip().strip('"')
    vx = {d.get('displayName') or pth.rsplit('/', 1)[-1].replace('.vmx', ''): d for pth, d in vx.items()}
    lat = [l.split() for l in g('lat').splitlines() if l.strip()]
    return {'ht': ('On' if c(r'Number of CPUs \(threads\)') > c('Number of cores') else 'Off') if c('Number of cores') else '', 'pw': pw.group(1).strip() if pw else '', 'vx': vx, 'lat': lat, 'n': n, 'pk': c('Number of packages'), 'co': c('Number of cores'), 'th': c(r'Number of CPUs \(threads\)'), 'nodes': nodes, 'vms': list(vms.values()), 'cf': cf, 'nic': nic}


def host_view(p, prev=None, dt=0, edges=()):
    """prev: 앞 조회의 VM별 이동 누적값, dt: 그 뒤 지난 초. 있으면 분당 이동 횟수를 낸다. edges: Edge VM 이름"""
    S, one = [], p['n'] <= 1; cpn = p['co'] // max(1, p['n']) if p['co'] else 0
    S.append({'title': 'Topology', 'cols': ['NUMA nodes', 'CPU packages', 'Cores', 'Threads', 'Cores per node', 'Hyperthreading', 'Power policy'], 'rows': [[p['n'], p['pk'], p['co'], p['th'], cpn or '', p.get('ht', ''), p.get('pw', '')]], 'num': [0, 1, 2, 3, 4],
              'note': 'This host has one NUMA node, so all memory and devices are local and node-to-node items do not apply. Scheduler settings, power policy, vNUMA layout and manual VM settings below still apply.' if one else 'Cores per node is the largest VM (in vCPUs) that fits in one node without spanning.'})
    F, N = [], ([] if one else p['nodes']); lo = [x['load'] for x in N]
    if p['pk'] and p['n'] > p['pk']: F.append(('info', 'Each CPU package is split into %d NUMA nodes (Intel Sub-NUMA Clustering or AMD NPS in the BIOS). Nodes are smaller, so VMs above %d vCPUs span nodes' % (p['n'] // p['pk'], cpn)))
    if p.get('pw') and 'High' not in p['pw']: F.append(('info', 'Power policy is %s. The CPU lowers its clock when idle, which adds latency for latency-sensitive VMs such as NSX Edge. For those hosts use High performance (and OS Controlled in the BIOS)' % p['pw']))
    if N:
        if max(lo) - min(lo) >= 30: F.append(('warn', 'CPU load of the NUMA nodes differs by %d points. VMs on the busy node wait longer (ready time)' % (max(lo) - min(lo))))
        tm = [x['total'] for x in N if x['total']]
        if tm and max(tm) > 1.1 * min(tm): F.append(('warn', 'Memory is not spread evenly across nodes (%s GB). Check the DIMM population per socket' % ' / '.join(str(gb(t)) for t in tm)))
        S.append({'title': 'NUMA nodes', 'cols': ['Node', 'CPU load %', 'vCPUs', 'vCPUs per core', 'Memory GB', 'Free GB', 'Free %'], 'rows': [[x['id'], x['load'], x['vcpu'], round(x['vcpu'] / cpn, 2) if cpn else '', gb(x['total']), gb(x['free']), V('warn' if x['free'] < .05 * x['total'] else 'ok', round(100 * x['free'] / x['total'], 1) if x['total'] else 0)] for x in N], 'num': [0, 1, 2, 3, 4, 5, 6], 'note': 'A large difference in CPU load or free memory between nodes means VMs are packed on one node. vCPUs per core above 3 on a node usually shows as CPU ready.'})
        F += [('warn', 'NUMA node %d has less than 5%% free memory. New memory of VMs on it is allocated on another node (remote)' % x['id']) for x in N if x['free'] < .05 * x['total']]
    if len(p.get('lat') or []) > 1: S.append({'title': 'Memory latency between nodes (sched-stats numa-latency)', 'cols': ['Line'], 'rows': [[' '.join(l)] for l in p['lat']], 'num': [], 'note': 'Access to a remote node is slower than to the local node. The larger the ratio, the more remote memory costs.'})
    nn = {z for _, z, _ in p['nic'] if z is not None}
    if p['nic']: S.append({'title': 'Uplinks by NUMA node', 'cols': ['Uplink', 'NUMA node'], 'rows': [[a, z if z is not None else 'Node 0 (the only node of this host)' if one else 'Not reported by the server (no PCI NUMA information from the BIOS)'] for a, z, _ in p['nic']], 'num': [], 'note': 'All uplinks are on node %d. Traffic of VMs on other nodes crosses the CPU interconnect.' % min(nn) if len(nn) == 1 else ''})
    R, rate = [], prev is not None and dt >= 20
    for v in p['vms']:
        t = v['loc'] + v['rem']; pc = round(100 * v['loc'] / t, 1) if t else 100.0; far = t > 262144 and pc < 80; nd = sorted((a, b) for a, b in v['nodes'].items() if b >= 1); two = len(nd) > 1 and min(b for _, b in nd) >= 20 and len(set(v['home'])) == 1
        cum = round(sum(v['cum']) / len(v['cum'])) if v['cum'] else None; wide = len(v['home']) > 1 or (cpn and v['w'] > cpn)
        lr = ldr = None
        if rate and v['name'] in prev:
            o = prev[v['name']]; lr = round(((v['lmig'] + v.get('lswap', 0)) - (o[0] + o[1])) * 60 / dt, 1); ldr = round((v.get('load', 0) + v.get('bal', 0) - o[2]) * 60 / dt, 1)
        st, why = V('ok', 'Local'), ''
        if t > 262144 and pc < 50: st, why = V('bad', 'Mostly remote memory'), 'Most memory is on another node'
        elif far: st, why = V('warn', 'Remote memory'), 'Part of the memory is on another node'
        elif two: st, why = V('warn', 'Runs on several nodes'), 'The home node is busy, so vCPUs run elsewhere'
        if lr is not None:
            if ldr is not None and ldr > lr and ldr >= 1:
                why = (why + '. ' if why else '') + 'Moves because nodes are busy (load balancing): reduce load on the host or the vCPU count'
                if st['!'] == 'ok': st = V('warn', 'Moved by load')
            elif lr >= 3 and cum is not None and cum < 90: why = (why + '. ' if why else '') + 'Moves often toward VMs it talks to and loses locality'; st = V('warn', 'Frequent moves')
            elif lr >= 1 and cum is not None and cum < 80: why = (why + '. ' if why else '') + 'Moves and keeps less than 80% local'; st = V('warn', 'Frequent moves')
            elif lr >= 3 and st['!'] == 'ok': why = 'Moves often, but memory locality is still fine. Little harm yet: watch'; st = V('info', 'Watch')
        if v['name'] in edges and nn and not set(v['home']) & nn:
            st = V('bad', 'Edge away from uplinks'); why = 'NSX Edge VM on node %s while uplinks are on node %s: every packet crosses the CPU interconnect' % (','.join(map(str, sorted(set(v['home'])))), ','.join(map(str, sorted(nn))))
            F.append(('bad', 'Edge VM %s: %s. Keep the Edge VM on the node of its uplinks' % (v['name'], why)))
        if far: F.append(('warn', 'VM %s: %.0f%% of its memory is on another NUMA node' % (v['name'], 100 - pc)))
        R.append([v['name'], ', '.join(map(str, sorted(set(v['home'])))), v['w'], len(v['home']), 'Yes' if wide else '', pc, gb(v['rem']), cum if cum is not None else '', ', '.join('%d: %.0f%%' % z for z in nd),
                  '' if lr is None else lr, '' if ldr is None else ldr, v['lmig'] + v.get('lswap', 0), v.get('load', 0) + v.get('bal', 0), st, why])
    R.sort(key=lambda r: (r[13]['!'] == 'ok', r[5]))
    if one and not R: S.append({'title': 'VMs', 'cols': ['Item'], 'rows': [['ESX does not track NUMA clients on a host with one NUMA node, so per-VM locality and moves are not available here.']], 'num': [], 'note': ''})
    else: S.append({'title': 'VMs', 'cols': ['VM', 'Home node', 'vCPUs', 'NUMA clients', 'Wide', 'Local now %', 'Remote GB', 'Local since power-on %', 'CPU time per node', 'Locality moves/min', 'Load moves/min', 'Locality moves', 'Load moves', 'Result', 'Why'], 'rows': R, 'num': [2, 3, 5, 6, 7, 9, 10, 11, 12],
              'note': 'Local now is the share of memory on the node where the VM runs; below 80% adds latency. Wide: the VM has more vCPUs than one node has cores, so ESX splits it. Locality moves bring VMs that talk to each other onto one node; load moves spread busy nodes. ' + ('Moves per minute are measured over the last %d seconds.' % dt if rate else 'Select Refresh after 20 seconds or more to see moves per minute.')})
    M = []
    for name, d in sorted((p.get('vx') or {}).items()):
        nv = int(d.get('numvcpus', '1') or 1); cps = int(d.get('cpuid.coresPerSocket', '0') or 0)
        for k, val in sorted(d.items()):
            e = ''
            if k == 'numa.nodeAffinity': e = 'Pinned to NUMA node %s. ESX cannot move it when the node is busy' % val
            elif k == 'sched.cpu.affinity' and val.lower() != 'all': e = 'Pinned to physical CPUs %s. Disables NUMA balancing for this VM' % val
            elif k == 'sched.mem.affinity' and val.lower() != 'all': e = 'Memory pinned to node %s' % val
            elif k == 'sched.cpu.latencySensitivity' and val.lower() == 'high': e = 'Latency sensitivity High: needs full CPU and memory reservation and gets exclusive cores'
            elif k == 'numa.vcpu.maxPerVirtualNode': e = 'vNUMA node size set by hand to %s vCPUs' % val
            elif k == 'numa.vcpu.preferHT' and val.upper() == 'TRUE': e = 'Counts hyperthreads as cores so the VM fits one node'
            elif k == 'vcpu.hotadd' and val.upper() == 'TRUE' and cpn and nv > cpn: e = 'CPU hot add on a wide VM hides the NUMA layout from the guest (no vNUMA)'
            elif k == 'cpuid.coresPerSocket' and cpn and cps > cpn: e = 'Virtual sockets of %d cores are larger than a physical node (%d cores): the guest sees the wrong layout' % (cps, cpn)
            if e: M.append([name, k, val, e]); F.append(('warn' if 'Pinned' in e or 'wrong' in e or 'hides' in e else 'info', 'VM %s: %s' % (name, e)))
    VN = []
    for name, d in sorted((p.get('vx') or {}).items()):
        z = d.get('_vnuma', '')
        if not z: continue
        m = re.search(r'(\d+) VCPUs (\d+) VPDs (\d+) PPDs', z); nv = int(d.get('numvcpus', '0') or 0)
        if m:
            vp, pp = int(m.group(2)), int(m.group(3)); st = V('ok', 'Matches') if vp == pp else V('warn', 'Guest layout differs from placement')
            if cpn and nv > cpn and vp == 1: st = V('warn', 'Wide VM shown as one node to the guest')
            VN.append([name, m.group(1), vp, pp, z[m.end():].strip(), st])
    if VN: S.append({'title': 'vNUMA layout per VM (vmware.log at the last power-on)', 'cols': ['VM', 'vCPUs', 'Virtual nodes (VPDs)', 'Physical placements (PPDs)', 'Options', 'Result'], 'rows': VN, 'num': [1, 2, 3], 'note': 'VPDs are the NUMA nodes the guest sees, PPDs the physical nodes ESX uses. A VM powered on long ago may have no line left in its rotated logs.'})
    if M: S.append({'title': 'VM settings that change NUMA placement', 'cols': ['VM', 'Setting', 'Value', 'Effect'], 'rows': M, 'num': [], 'note': 'Read from the configuration files of running VMs (read only). Remove manual settings unless a vendor requires them.'})
    if p['cf']:
        S.append({'title': 'NUMA scheduler settings', 'cols': ['Setting', 'Current', 'Default', 'Reboot needed to change', 'Result'], 'rows': [[a, b, c, r, V('ok', 'Default') if b == c else V('warn', 'Changed')] for a, b, c, r in p['cf']], 'num': [1, 2], 'note': 'Host-wide advanced settings (Numa.*). LocalityWeightActionAffinity drives the locality moves above.'}); F += [('info', 'Numa.%s is %s, the default is %s' % (a, b, c)) for a, b, c, *_ in p['cf'] if b != c]
    return {'sections': S, 'find': F}


NSNAP = {}


def host(f, x):
    import time as _t
    nic = [n['name'] for n in x['children'] if n['kind'] == 'vmnic']
    p = host_parse(f.ssh('host', x['ip']).run(CMD + '; '.join('echo "#%s"; vsish -e cat /net/pNics/%s/properties | grep -E "NUMA Node"' % (n, n) for n in nic), timeout=60))
    now = _t.time(); old = NSNAP.get(x['ip']); cur = {v['name']: (v['lmig'], v.get('lswap', 0), v.get('load', 0) + v.get('bal', 0)) for v in p['vms']}
    prev, dt = (old[1], int(now - old[0])) if old and now - old[0] < 3600 else (None, 0)
    if not old or now - old[0] >= 20: NSNAP[x['ip']] = (now, cur)
    edges = {e['name'] for e in f.tree_.get('edges', [])}
    return host_view(p, prev, dt, edges)


def edge_view(dp, ports, sysfs):
    """dp: get dataplane, ports: [(이름, get physical-port json)], sysfs: root로 읽은 노드 정보(없으면 '')"""
    d = dict((a.strip(), b.strip()) for a, b in (l.split(':', 1) for l in dp.splitlines() if ':' in l)); bm = d.get('Is_bare_metal_edge', '').lower() == 'true'
    rng = lambda t: [n for a, b in re.findall(r'(\d+)(?:-(\d+))?', t or '') for n in range(int(a), int(b or a) + 1)]      # 0-3,5 → 0,1,2,3,5
    sv = set(rng(d.get('Service_corelist'))); cores = [z for z in rng(d.get('Corelist')) if z not in sv]; node, info = {}, {}      # Service 코어는 DPDK 코어가 아니다
    for m in re.finditer(r'^@node(\d+)\n(.*?)(?=^@node|\Z)', sysfs, re.M | re.S):
        k = int(m.group(1)); b = m.group(2); l = b.split('\n', 1)[0]
        for r in l.split(','):
            q = r.strip().split('-')
            if q[0].isdigit():
                for c in range(int(q[0]), int(q[-1]) + 1): node[c] = k
        q = lambda t: int((re.search(t + r':\s*(\d+)', b) or [0, 0])[1]); info[k] = {'cpus': l.strip(), 'total': q('MemTotal'), 'free': q('MemFree'), 'ht': q('HugePages_Total'), 'hf': q('HugePages_Free')}
    F, cn = [], {}
    for c in cores: cn.setdefault(node.get(c), []).append(c)
    S = [{'title': 'Summary', 'cols': ['Edge type', 'NUMA nodes', 'DPDK cores (Corelist)', 'Huge page memory MB'], 'rows': [['Bare Metal' if bm else 'VM', len(info) or 'Needs Edge root login', len(cores), d.get('Hugepage_mem', '')]], 'num': [2], 'note': ('This Edge has one NUMA node, so all cores and ports are local. There is nothing to place.' if len(info) == 1 else '') + ('' if bm or len(info) != 1 else ' For a VM Edge, also check the NUMA tab of the ESX host it runs on.')}]
    if info: S.append({'title': 'NUMA nodes', 'cols': ['Node', 'CPUs', 'DPDK cores on this node', 'Memory GB', 'Free GB', 'Huge pages', 'Huge pages free'], 'rows': [[k, i['cpus'], ', '.join(map(str, cn.get(k, []))) or 'None', gb(i['total']), gb(i['free']), i['ht'], i['hf']] for k, i in sorted(info.items())], 'num': [3, 4, 5, 6], 'note': ''})
    R = []
    for n, p in ports:
        s = p.get('socket'); s = int(s) if str(s).lstrip('-').isdigit() and int(s) >= 0 else None; near = cn.get(s, []) if s is not None else []
        if s is None: st = V('', 'Cannot compare: the device does not report the NUMA node of this port')
        elif not info: st = V('', 'Needs Edge root login to compare with the cores')
        elif len(info) == 1: st = V('ok', 'Local')
        elif not near: st = V('bad', 'No DPDK core on the port node'); F.append(('bad', 'Port %s is on NUMA node %d but no DPDK core is' % (n, s)))
        elif len(near) < len(cores): st = V('warn', '%d of %d DPDK cores are remote' % (len(cores) - len(near), len(cores))); F.append(('warn', 'Port %s is on NUMA node %d, %d of %d DPDK cores are on another node' % (n, s, len(cores) - len(near), len(cores))))
        else: st = V('ok', 'Local')
        R.append([n, p.get('pci', ''), p.get('driver', ''), 'Not reported by the device' if s is None else s, ', '.join(map(str, near)), p.get('rx_queue', ''), p.get('tx_queue', ''), st])
    S.append({'title': 'Ports', 'cols': ['Port', 'PCI', 'Driver', 'NUMA node', 'DPDK cores on that node', 'Rx queues', 'Tx queues', 'Result'], 'rows': R, 'num': [5, 6], 'note': 'A core that polls a port of another NUMA node reads every packet across the CPU interconnect. Throughput drops and latency rises. Use ports and DPDK cores on the same node.'})
    return {'sections': S, 'find': F}


def edge(f, x):
    from devices import js
    P = [(p['name'], js(f.cli(x['ip'], 'get physical-port %s | json' % p['lif']))) for p in x['children'] if p['kind'] == 'pport']; s, w = '', ''
    try: s = f.ssh('edgeroot', x['ip']).run('for n in /sys/devices/system/node/node[0-9]*; do echo @node${n##*node}; cat $n/cpulist; grep -E "MemTotal|MemFree|HugePages_(Total|Free)" $n/meminfo; done')
    except Exception as e: w = str(e)
    r = edge_view(f.cli(x['ip'], 'get dataplane'), [(n, p if isinstance(p, dict) else {}) for n, p in P], s)
    if w: r['sections'][0]['note'] = 'CPU and memory nodes were not read: ' + w
    return r


def rate_cmd(secs, step):
    """정한 시간 동안 step 초마다 VM별 NUMA 이동 누적값을 읽는다(조회만). 끝에 VM별 메모리 로컬 비율."""
    n = max(1, int(secs) // int(step))
    return ('echo @vm; localcli vm process list; echo @opt; vsish -e get /config/Numa/intOpts/LocalityWeightActionAffinity 2>/dev/null; echo @nodes; vsish -e ls /memory/nodeList/; '
            'i=0; while [ $i -le %d ]; do echo "@s $(date +%%s)"; sched-stats -t numa-migration; [ $i -lt %d ] && sleep %d; i=$((i+1)); done; echo @cl; sched-stats -t numa-clients') % (n, n, int(step))


def rate(o):
    """rate_cmd 출력 → VM별 분당 이동 추이와 판정.
    판정(esxi-numa-diag numa-mig-rate.sh 기준): locality 이동(localityMig + localitySwap)이 분당 3회 이상이고 누적 로컬 메모리 90% 미만이면 첫째 후보,
    분당 1회 이상이고 80% 미만이면 둘째 후보, 분당 3회 이상이지만 로컬 비율이 좋으면 관찰, load 이동이 더 많으면 CPU 부하가 원인."""
    vm = dict((c, n) for c, n in re.findall(r'VMX Cartel ID:\s*(\d+)\s*\n(?:.*\n)*?\s*Display Name:\s*(.*)', o))
    opt = re.search(r'Current value:\s*(\d+)', o.split('@opt', 1)[-1].split('@nodes', 1)[0]); dflt = re.search(r'Default value:\s*(\d+)', o.split('@opt', 1)[-1].split('@nodes', 1)[0])
    nodes = len([l for l in o.split('@nodes', 1)[-1].split('@s', 1)[0].splitlines() if l.strip()])
    S = []
    for blk in o.split('\n@s ')[1:]:
        t, _, body = blk.partition('\n'); agg = {}
        for w in (l.split() for l in body.split('@cl')[0].splitlines()):
            if len(w) >= 12 and w[0].startswith('vm.') and w[3].isdigit():
                a = agg.setdefault(w[0], [0, 0, 0, 0]); a[0] += int(w[3]); a[1] += int(w[4]); a[2] += int(w[5]) + int(w[10]); a[3] += int(w[7])
        if t.strip().isdigit(): S.append((int(t.strip()), agg))
    cl = {}
    for w in (l.split() for l in o.split('@cl', 1)[-1].splitlines()):
        if len(w) >= 10 and w[0].startswith('vm.') and w[6].isdigit():
            c = cl.setdefault(w[0], {'home': set(), 'loc': 0, 'rem': 0, 'cw': 0, 'cs': 0}); c['home'].add(w[3]); lm, rm = int(w[6]), int(w[7]); c['loc'] += lm; c['rem'] += rm
            c['cw'] += lm + rm; c['cs'] += (lm + rm) * float(w[9])
    out, T = [], [t for t, _ in S]
    for g in sorted({k for _, a in S for k in a}):
        name = vm.get(g[3:], g); ser = []
        for (t0, a0), (t1, a1) in zip(S, S[1:]):
            if g in a0 and g in a1 and t1 > t0: ser.append((t1, round((a1[g][2] - a0[g][2]) * 60 / (t1 - t0), 1)))
        if len(S) < 2 or g not in S[0][1] or g not in S[-1][1]: continue
        dt = (S[-1][0] - S[0][0]) / 60 or 1; d = [(S[-1][1][g][i] - S[0][1][g][i]) / dt for i in range(4)]
        c = cl.get(g, {}); cumm = round(c['cs'] / c['cw'], 1) if c.get('cw') else None; curr = round(100 * c['loc'] / (c['loc'] + c['rem']), 1) if c.get('loc', 0) + c.get('rem', 0) else None
        loc, load = round(d[2], 1), round(d[1], 1)
        v = ''
        if loc >= 3 and cumm is not None and cumm < 90: v = 'First candidate'
        elif loc >= 1 and cumm is not None and cumm < 80: v = 'Second candidate'
        elif loc >= 3: v = 'Watch'
        if load > loc and load >= 1: v = 'CPU load is the cause'
        out.append({'name': name, 'home': ','.join(sorted(c.get('home', []))), 'curr': curr, 'cumm': cumm, 'loc': loc, 'load': load, 'bal': round(d[0], 1), 'v': v, 'ser': ser})
    out.sort(key=lambda z: (-z['loc'], z['name']))
    return {'t': T, 'vms': out, 'opt': int(opt.group(1)) if opt else None, 'dflt': int(dflt.group(1)) if dflt else None, 'nodes': nodes}
