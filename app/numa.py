"""NUMA 배치 — ESX 호스트와 Edge(Bare Metal 포함). 조회 명령만 쓰고 hostd를 거치지 않는다."""
import re
DEF = ('LocalityWeightActionAffinity', 'LocalityWeightMem', 'MigThreshold', 'MigImbalanceThreshold', 'MinMigInterval', 'RebalanceEnable', 'PageMigEnable', 'MonMigEnable', 'PreferHT')
CMD = 'echo @v; vmware -v; echo @cpu; vsish -e cat /hardware/cpu/cpuInfo; echo @nl; vsish -e ls /memory/nodeList; echo @pn; sched-stats -t numa-pnode; echo @cl; sched-stats -t numa-clients; echo @cn; sched-stats -t numa-cnode; echo @mg; sched-stats -t numa-migration; echo @vm; localcli vm process list; echo @cf; for o in %s; do echo "=$o"; vsish -e get /config/Numa/intOpts/$o 2>/dev/null | grep -E "Current|Default"; done; echo @nic; ' % ' '.join(DEF)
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
        if w[0] in vms: vms[w[0]]['mig'] += int(w[7]); vms[w[0]]['lmig'] += int(w[5])
    for w in rows(g('cn'), 8):
        if w[0] in vms and re.match(r'\d+$', w[3]): vms[w[0]]['nodes'][int(w[3])] = vms[w[0]]['nodes'].get(int(w[3]), 0) + float(w[5])
    cf = []
    for m in re.finditer(r'^=(\w+)\n(.*?)(?=^=|\Z)', g('cf'), re.M | re.S):
        a, b = re.search(r'Current value:\s*(-?\d+)', m.group(2)), re.search(r'Default value:\s*(-?\d+)', m.group(2))
        if a and b: cf.append([m.group(1), a.group(1), b.group(1)])
    nic = []
    for m in re.finditer(r'^#(\w+)\n(.*?)(?=^#\w+\n|\Z)', g('nic'), re.M | re.S):
        z = re.search(r'Device NUMA Node:\s*(\d+)', m.group(2)); z = int(z.group(1)) if z else None; nic.append((m.group(1), None if z is None or z >= 4294967295 else z, 'Up' if re.search(r'Link (?:Up|Status)\s*:\s*(?:1|Up|true)', m.group(2), re.I) else ''))
    return {'n': n, 'pk': c('Number of packages'), 'co': c('Number of cores'), 'th': c(r'Number of CPUs \(threads\)'), 'nodes': nodes, 'vms': list(vms.values()), 'cf': cf, 'nic': nic}


def host_view(p):
    S, one = [], p['n'] <= 1
    S.append({'title': 'Topology', 'cols': ['NUMA nodes', 'CPU packages', 'Cores', 'Threads'], 'rows': [[p['n'], p['pk'], p['co'], p['th']]], 'num': [0, 1, 2, 3], 'note': 'This host has one NUMA node, so all memory and devices are local. There is nothing to place.' if one else ''})
    if one: return {'sections': S, 'find': []}
    F, N = [], p['nodes']; lo = [x['load'] for x in N]
    if N:
        if max(lo) - min(lo) >= 30: F.append(('warn', 'Load of the NUMA nodes differs by %d points' % (max(lo) - min(lo))))
        S.append({'title': 'NUMA nodes', 'cols': ['Node', 'CPU load %', 'vCPUs', 'Memory GB', 'Free GB', 'Free %'], 'rows': [[x['id'], x['load'], x['vcpu'], gb(x['total']), gb(x['free']), V('warn' if x['free'] < .05 * x['total'] else 'ok', round(100 * x['free'] / x['total'], 1) if x['total'] else 0)] for x in N], 'num': [0, 1, 2, 3, 4, 5], 'note': 'A large difference in CPU load or free memory between nodes makes VMs use remote memory.'})
        F += [('warn', 'NUMA node %d has less than 5%% free memory' % x['id']) for x in N if x['free'] < .05 * x['total']]
    nn = {z for _, z, _ in p['nic'] if z is not None}
    if p['nic']: S.append({'title': 'Uplinks by NUMA node', 'cols': ['Uplink', 'NUMA node'], 'rows': [[a, 'Unknown' if z is None else z] for a, z, _ in p['nic']], 'num': [], 'note': 'All uplinks are on node %d. Traffic of VMs on other nodes crosses the CPU interconnect.' % min(nn) if len(nn) == 1 else ''})
    R = []
    for v in p['vms']:
        t = v['loc'] + v['rem']; pc = round(100 * v['loc'] / t, 1) if t else 100.0; far = t > 262144 and pc < 80; nd = sorted((a, b) for a, b in v['nodes'].items() if b >= 1); two = len(nd) > 1 and min(b for _, b in nd) >= 20 and len(set(v['home'])) == 1
        st = V('bad', 'Mostly remote memory') if t > 262144 and pc < 50 else V('warn', 'Remote memory') if far else V('warn', 'Runs on several nodes') if two else V('ok', 'Local')
        if far: F.append(('warn', 'VM %s: %.0f%% of its memory is on another NUMA node' % (v['name'], 100 - pc)))
        R.append([v['name'], ', '.join(map(str, sorted(set(v['home'])))), v['w'], pc, gb(v['rem']), round(sum(v['cum']) / len(v['cum'])) if v['cum'] else '', ', '.join('%d: %.0f%%' % z for z in nd), v['lmig'], v['mig'], st])
    R.sort(key=lambda r: r[3]); S.append({'title': 'VMs', 'cols': ['VM', 'Home node', 'vCPUs', 'Local now %', 'Remote GB', 'Local since power-on %', 'CPU time per node', 'Locality moves', 'All moves', 'Result'], 'rows': R, 'num': [2, 3, 4, 5, 7, 8], 'note': 'Local now is the share of memory on the node where the VM runs. Below 80% adds latency. Locality moves count moves that brought communicating VMs together; a fast growing number means the VM bounces between nodes.'})
    if p['cf']:
        S.append({'title': 'NUMA scheduler settings', 'cols': ['Setting', 'Current', 'Default', 'Result'], 'rows': [[a, b, c, V('ok', 'Default') if b == c else V('warn', 'Changed')] for a, b, c in p['cf']], 'num': [1, 2], 'note': ''}); F += [('info', 'Numa.%s is %s, the default is %s' % (a, b, c)) for a, b, c in p['cf'] if b != c]
    return {'sections': S, 'find': F}


def host(f, x):
    nic = [n['name'] for n in x['children'] if n['kind'] == 'vmnic']
    return host_view(host_parse(f.ssh('host', x['ip']).run(CMD + '; '.join('echo "#%s"; vsish -e cat /net/pNics/%s/properties | grep -E "NUMA Node"' % (n, n) for n in nic), timeout=60)))


def edge_view(dp, ports, sysfs):
    """dp: get dataplane, ports: [(이름, get physical-port json)], sysfs: root로 읽은 노드 정보(없으면 '')"""
    d = dict((a.strip(), b.strip()) for a, b in (l.split(':', 1) for l in dp.splitlines() if ':' in l)); bm = d.get('Is_bare_metal_edge', '').lower() == 'true'
    cores = [int(z) for z in re.findall(r'\d+', d.get('Corelist', ''))]; node, info = {}, {}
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
        if s is None: st = V('warn', 'Node unknown')
        elif not info: st = V('', 'Needs Edge root login to compare with the cores')
        elif len(info) == 1: st = V('ok', 'Local')
        elif not near: st = V('bad', 'No DPDK core on the port node'); F.append(('bad', 'Port %s is on NUMA node %d but no DPDK core is' % (n, s)))
        elif len(near) < len(cores): st = V('warn', '%d of %d DPDK cores are remote' % (len(cores) - len(near), len(cores))); F.append(('warn', 'Port %s is on NUMA node %d, %d of %d DPDK cores are on another node' % (n, s, len(cores) - len(near), len(cores))))
        else: st = V('ok', 'Local')
        R.append([n, p.get('pci', ''), p.get('driver', ''), 'Unknown' if s is None else s, ', '.join(map(str, near)), p.get('rx_queue', ''), p.get('tx_queue', ''), st])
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
