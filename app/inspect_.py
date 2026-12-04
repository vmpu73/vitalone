"""대상별 상세 조회. 명령은 모두 읽기 전용이며 대상 값은 NSX · 장비에서 읽어 검증한 것만 쓴다."""
import re
from devices import js, num


def T(cols, rows, n=(), note=''): return {'cols': cols, 'rows': rows, 'num': list(n), 'note': note}
def R(text, note=''): return {'raw': text.strip() or '(no output)', 'note': note}
def up(s): return {'!': 'ok' if str(s).lower() in ('up', 'estab', 'established', 'active', 'connected', 'running', 'stable', 'reach', 'perm') else 'bad', 'v': str(s)}


def bgp_rows(f, ip, sr):
    out = []
    for af, v in js(f.cli(ip, 'get logical-router %s bgp neighbor summary | json' % sr)).items():
        if not isinstance(v, dict): continue
        for n, p in (v.get('peers') or {}).items(): out.append((af, n, p.get('remoteAs'), p.get('state'), p.get('peerUptime'), (p.get('peerBfdStatus') or {}).get('status', 'unused'), p.get('pfxRcd'), p.get('pfxSnt'), v.get('as')))
    return out


def bgp(f, x):
    r = bgp_rows(f, x['edge'], x['sr']); return T(['AF', 'Neighbor', 'Remote AS', 'State', 'Uptime', 'BFD', 'Received prefixes', 'Advertised prefixes', 'Local AS'], [[a, n, b, up(s), t, up(d) if d != 'unused' else d, i, o, l] for a, n, b, s, t, d, i, o, l in r], (6, 7))


def routes(f, x):
    rows = []
    for p, v in js(f.cli(x['edge'], 'get logical-router %s route | json' % x['sr'], timeout=90)).items():
        if not isinstance(v, list): continue
        for e in v:
            for h in e.get('nexthops') or [{}]: rows.append([p, {'b': 'BGP', 'c': 'Connected', 's': 'Static', 't0s': 'T0 Static', 't1s': 'T1 Static', 't1d': 'T1 DNS forwarder', 't1ipsec': 'T1 IPsec local IP', 'isr': 'Inter-SR', 'ivs': 'Inter-VRF static', 't0c': 'T0 Connected', 't1c': 'T1 Connected', 't1l': 'T1 LB VIP', 't1n': 'T1 NAT', 't0n': 'T0 NAT', 't1ls': 'T1 LB SNAT', 'o': 'OSPF'}.get(e.get('protocol'), e.get('protocol')), h.get('ip', ''), h.get('interfaceName', ''), e.get('distance', ''), e.get('metric', ''), 'Selected' if e.get('destSelected') else ''])
            if len(rows) > 5000: return T(['Prefix', 'Type', 'Next Hop', 'Interface', 'AD', 'Metric', ''], rows, (4, 5), 'Truncated at 5,000')
    return T(['Prefix', 'Type', 'Next Hop', 'Interface', 'AD', 'Metric', ''], rows, (4, 5))


def fwd(f, x):
    rows, pre = [], ''
    for l in f.cli(x['edge'], 'get logical-router %s forwarding' % x['sr'], timeout=90).splitlines():
        m = re.match(r'(\S*/\d+|\s{8,})\s*([0-9a-f.:]*)\s+(\w+)?\s+([0-9a-f-]{36})\s*(\S*)', l)
        if m: pre = m.group(1).strip() or pre; rows.append([pre, m.group(2), f.lif_name(m.group(4)), m.group(5)])
    return T(['Prefix', 'Gateway', 'Interface', 'Gateway MAC'], rows[:5000])


def neigh(f, x):
    rows = []
    for v in js(f.cli(x['edge'], 'get logical-router %s neighbor | json' % x['sr'])).values():
        for a in (v.get('arp') or []) if isinstance(v, dict) else []: rows.append([a.get('ip'), a.get('mac'), a.get('state'), f.lif_name(a.get('ifuuid', '')), (a.get('stats') or {}).get('solicit_out_fail', ''), a.get('last event', '')])
    return T(['IP', 'MAC', 'State', 'Interface', 'ARP request failed', 'Last change (UTC)'], rows, (4,))


def bfd(f, x):
    r = js(f.cli(x['ip'], 'get bfd-sessions | json')); return T(['Type', 'Local', 'Remote', 'State', 'Encapsulation', 'Interval (ms)', 'Diagnostic', 'Last down (UTC)', 'Last up (UTC)'], [[b.get('session_type') or b.get('intf_type'), b.get('local_address'), b.get('remote_address'), up(b.get('state')), b.get('encap') if b.get('encap') not in (None, 'null') else '', b.get('rx_interval'), b.get('diag'), b.get('last_down_time', ''), b.get('last_up_time', '')] for b in r], (5,))


def tunnels(f, x): return T(['Encap', 'Local TEP', 'Remote TEP', 'MTU', 'Admin state', 'Rx packets', 'Tx packets', 'Rx drops', 'Tx drops'], [[t.get('encap'), t.get('local-vtep-ip'), t.get('remote-vtep-ip'), t.get('mtu'), up(t.get('admin')), t['stats'].get('rx_pkts'), t['stats'].get('tx_pkts'), t['stats'].get('rx_drops'), t['stats'].get('tx_drops')] for t in js(f.cli(x['ip'], 'get tunnel-ports | json'))], (3, 5, 6, 7, 8), 'Drops are cumulative since boot')


def ecluster(f, x):
    j = js(f.cli(x['ip'], 'get edge-cluster status | json')); rows = [['Node status', up(j.get('node_status'))], ['Edge HA', '%s (since %s UTC)' % (j.get('ha_state'), j.get('ha_state_since'))], ['Admin state', up(j.get('admin_state'))], ['VTEP', up(j.get('vtep_state'))], ['Overlay', up(j.get('overlay_network'))]] + [[k, up(v)] for k, v in (j.get('service_status') or {}).items()]
    for p in j.get('peers', []): rows += [['Peer Edge %s' % s.get('remote_ip'), up(s.get('state'))] for s in p.get('sessions', [])] + ([['Peer Edge last down (UTC)', p['last_down_time']]] if p.get('last_down_time') else [])
    return T(['Item', 'Value'], rows)


def perf(f, x):
    p = js(f.cli(x['ip'], 'get dataplane perfstats 2')); c = next((z['CpuStats'] for z in p if 'CpuStats' in z), [])
    return T(['Core', 'Utilization', 'Rx pps', 'Tx pps', 'slowpath pps', 'crypto pps', 'intercore pps', 'kni pps', 'Packets per poll'], [[z.get('core')] + [num(z.get(k)) if str(z.get(k))[:1].isdigit() else 'n/a' for k in ('usage', 'rx', 'tx', 'slowpath', 'crypto', 'intercore', 'kni', 'rx_pkts/pollround')] for z in c], range(1, 9), '2-second measurement. slowpath is packets not handled by the fast path, such as new connections')


def flowc(f, x):
    rows = []
    for k, v in js(f.cli(x['ip'], 'get dataplane flow-cache stats | json')).items():
        for z in v if isinstance(v, list) else []: rows.append([k, z.get('core'), z.get('active'), z.get('hit_rate'), z.get('hits'), z.get('misses'), z.get('insertions'), z.get('skipped'), z.get('max_seen_percentage') and round(z['max_seen_percentage'], 1)])
    return T(['Cache', 'Core', 'Used', 'Hit rate', 'Hits', 'Misses', 'Insertions', 'Skipped', 'Max used %'], rows, (4, 5, 6, 7, 8), 'Hits and misses are cumulative')


def mempool(f, x): return T(['Memory pool', 'Size', 'In use', 'Used %', 'Description'], [[z['name'], z['size'], z['in_use_count'], round(100 * z['in_use_count'] / z['size'], 1) if z.get('size') else 0, z.get('description', '')] for z in js(f.cli(x['ip'], 'get dataplane memory stats | json'))], (1, 2, 3))
def efs(f, x): return R(f.cli(x['ip'], 'get memory-stats').split('SwapCached')[0] + '\n' + f.cli(x['ip'], 'get filesystem-stats'))
def ectl(f, x): return R('[Manager]\n' + f.cli(x['ip'], 'get managers') + '\n[Controller]\n' + f.cli(x['ip'], 'get controllers'))
def elog(f, x): return R(f.ssh('edgeroot', x['ip']).run("tail -n 300 /var/log/syslog | grep -vE 'level=\"(INFO|DEBUG)\"'"), 'Last 300 lines without INFO · DEBUG (UTC)')
def eports(f, x): return T(['Port', 'Link', 'Speed', 'Duplex', 'MAC', 'Rx errors', 'Rx missed', 'No buffer', 'Tx drops'], [[p.get('name'), 'Not in use' if p.get('interface_in_use') == 'no' else up(p.get('link', p.get('link_status', '?'))), p.get('speed', ''), p.get('duplex', ''), p.get('mac', '')] + [s.get(k, '') for k in ('rx_errors', 'rx_misses', 'rx_nombufs', 'tx_drops')] for p in js(f.cli(x['ip'], 'get physical-ports | json')) for s in [f.pstat(x['ip'], p)]], (5, 6, 7, 8), 'Errors · drops are cumulative')


def gfw_rules(f, x):
    if not x.get('gfw'): return T(['Rules'], [], (), 'Gateway firewall and NAT are not applied to this interface')
    j = js(f.cli(x['edge'], 'get firewall %s ruleset rules | json' % x['lif'])); st, cur = {}, None
    for l in f.cli(x['edge'], 'get firewall %s ruleset stats' % x['lif']).splitlines():
        m = re.match(r'\s*(Rule ID|Hits|Active connections|Input packets|Output packets|Evaluations)\s*:\s*(\d+)', l)
        if m:
            if m.group(1) == 'Rule ID': cur = st.setdefault(m.group(2), {})
            elif cur is not None: cur[m.group(1)] = int(m.group(2))
    rows = []
    for k, t in (('dnat', 'DNAT'), ('snat', 'SNAT'), ('firewall', 'FW')):
        for r in j.get(k) or []: s = st.get(str(r.get('ruleid')), {}); a = re.search(r'\b(accept|drop|reject|block|pass)\b', r.get('rule', '')); rows.append([t, r.get('ruleid'), r.get('rule'), {'!': 'bad', 'v': a.group(1)} if a and a.group(1) in ('drop', 'reject', 'block') else (a.group(1) if a else ''), s.get('Hits', ''), s.get('Active connections', ''), s.get('Input packets', ''), s.get('Output packets', '')])
    return T(['Type', 'Rule ID', 'Rules', 'Action', 'Hits', 'Active connections', 'Rx packets', 'Tx packets'], rows, (4, 5, 6, 7), 'Rules actually applied on the Edge')


def lifdrop(f, x):
    for v in js(f.cli(x['edge'], 'get logical-router %s interfaces | json' % x['sr'])).values():
        for p in v.get('ports', []):
            if p.get('ifuuid') == x['lif']: return T(['Counter', 'Cumulative'], [[k, {'!': 'bad', 'v': n} if 'drop' in k and n else n] for k, n in sorted(p['stats'].items(), key=lambda z: (not ('drop' in z[0] and z[1]), z[0])) if n or 'drop' not in k], (1,), 'Zero drop counters are omitted')
    return T(['Counter', 'Cumulative'], [])


def blocks(t, head): return [dict((k.strip(), v.strip()) for k, _, v in (l.partition(':') for l in b.splitlines()) if v) for b in re.split(r'(?m)^%s\s*$' % head, t)[1:]]
def lb_vs(f, x): return T(['Virtual Servers', 'VIP', 'Port', 'State'], [[b.get('Display-Name'), b.get('IP'), b.get('Port'), up(b.get('Status'))] for b in blocks(f.cli(x['edge'], 'get load-balancer %s virtual-servers status' % x['lb']), 'Virtual Server')])
def lb_pool(f, x): return T(['Pool', 'State', 'Member', 'Up', 'Backup Up'], [[b.get('Display-Name'), up(b.get('Status')), b.get('Members'), b.get('Primary-UP-No'), b.get('Backup-UP-No')] for b in blocks(f.cli(x['edge'], 'get load-balancer %s pools status' % x['lb']), 'Pool')], (2, 3, 4))
def lb_hc(f, x):
    rows = []
    for l in f.cli(x['edge'], 'get load-balancer %s health-check-table' % x['lb']).splitlines():
        m = re.match(r'\w+\s+\S+\s+(\w+)\s+(\S+:\d+)\s+(up|down|\w+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\w{3} +\d+ \S+)\s+(\w{3} +\d+ \S+)\s*(.*)', l)
        if m: rows.append([m.group(2), m.group(1), up(m.group(3)), m.group(4), m.group(5), m.group(7), m.group(8), m.group(9).strip()])
    return T(['Member', 'Check', 'State', 'Success count', 'Fail count', 'Checked at (UTC)', 'State change (UTC)', 'Reason · response code'], rows, (3, 4))
def lb_ses(f, x):
    """LB가 지금 처리 중인 세션: 클라이언트 → VIP → (SNAT) → 서버"""
    o = f.cli(x['edge'], 'get load-balancer %s session-tables' % x['lb'], timeout=90); L = o.splitlines()
    h = next((i for i, l in enumerate(L) if l.split()[:2] == ['TABLE', 'ID']), None)
    if h is None: return R(o, 'Sessions the LB is handling now')
    k = L[h].split(); rows = []
    for l in L[h + 1:]:
        v = l.split()
        if len(v) < len(k): continue
        d = dict(zip(k, v)); ap = lambda a, p: '%s:%s' % (d.get(a, ''), d.get(p, '')) if d.get(a) not in (None, '', '-') else ''
        rows.append([d.get('TABLE', ''), d.get('PROTO', ''), ap('CADDR', 'CPORT'), ap('VADDR', 'VPORT'), ap('SADDR', 'SPORT'), ap('DADDR', 'DPORT')])
    by = {}
    for r_ in rows: by[r_[5].rsplit(':', 1)[0]] = by.get(r_[5].rsplit(':', 1)[0], 0) + 1
    per = ', '.join('%s %d' % (a or 'not yet sent to a server', n) for a, n in sorted(by.items(), key=lambda z: -z[1])[:8])
    return T(['Table', 'Protocol', 'Client', 'VIP', 'SNAT (source the server sees)', 'Server'], rows, (),
             'Sessions this LB is handling now: %d. %s Read from the Edge where the LB is active (get load-balancer session-tables).' % (len(rows), ('By server: ' + per + '.') if rows else 'No session at the moment the table was read.'))

def lb_err(f, x): return R(f.ssh('edge', x['edge']).run('get load-balancer %s error-log' % x['lb'], timeout=60)[-20000:])
def lb_persist(f, x): return R(f.cli(x['edge'], 'get load-balancer %s persistence-tables' % x['lb'], timeout=60))


def H(cmd, note='', key='ip'): return lambda f, x: R(f.ssh('host', x[key]).run(cmd, timeout=60), note)


def hbfd(f, x):
    rows = []
    for l in f.ssh('host', x['ip']).run('nsxdp-cli bfd sessions list').splitlines():
        c = re.split(r'\s{2,}', l.strip())
        if len(c) >= 10 and re.match(r'\d+\.', c[0]): rows.append([c[1], c[0], up(c[6]), c[7], c[9], c[4], c[5]])
    return T(['Local TEP', 'Remote TEP', 'State', 'Diagnostic', 'Flap', 'Rx', 'Tx'], rows, (4, 5, 6))


def dfw_rules(f, x): return R(f.ssh('host', x['host']).run('vsipioctl getrules -f %s' % x['filter']), 'DFW rules actually applied to this vNIC') if x.get('filter') else R('This vNIC has no DFW filter')
def dfw_stat(f, x): return R(f.ssh('host', x['host']).run('vsipioctl getfilterstat -f %s; vsipioctl getconncount -f %s' % (x['filter'], x['filter']))) if x.get('filter') else R('This vNIC has no DFW filter')
def dfw_set(f, x): return R(f.ssh('host', x['host']).run('vsipioctl getaddrsets -f %s' % x['filter'])) if x.get('filter') else R('This vNIC has no DFW filter')
def vport(f, x): b = '/net/portsets/%s/ports/%s/' % (x['portset'], x['port']); return R(f.ssh('host', x['host']).run(''.join('vsish -e cat %s%s 2>/dev/null; ' % (b, z) for z in ('status', 'stats', 'clientStats', 'vmxnet3/rxSummary', 'vmxnet3/txSummary'))), 'Cumulative')
def nic(f, x): return R(f.ssh('host', x['host']).run('localcli network nic get -n %s; localcli network nic stats get -n %s; localcli network nic ring current get -n %s; localcli network nic ring preset get -n %s' % ((x['name'],) * 4)), 'Cumulative')
def _nn(f, v):
    """알람의 노드 표시가 UUID 이면 인벤토리 이름(nsx01 등)으로 바꾼다"""
    try:
        for k in ('mgr', 'edges', 'hosts'):
            for d in (getattr(f, 'tree_', None) or {}).get(k, []):
                if v and v in (d.get('node'), d.get('id', '').split(':', 1)[-1], d.get('uuid')): return d['name']
    except Exception: pass
    return v


def _un(f, t):
    """알람 설명 안의 노드 UUID 를 이름으로(예: 3ea33a18-… → nsx03)"""
    try:
        for k in ('mgr', 'edges', 'hosts'):
            for d in (getattr(f, 'tree_', None) or {}).get(k, []):
                u = d.get('node') or ''
                if u and u in t: t = t.replace(u, d['name'])
    except Exception: pass
    return t


def alarms(f, x=None): return T(['Severity', 'Feature', 'Alarm', 'Object', 'Details', 'Recommended action'], [[{'!': 'bad' if a.get('severity') in ('CRITICAL', 'HIGH') else 'warn', 'v': a.get('severity') + (' (acknowledged)' if a.get('status') == 'ACKNOWLEDGED' else '')}, a.get('feature_display_name'), a.get('event_type_display_name'), _nn(f, a.get('node_display_name') or a.get('node_id') or a.get('entity_id', '')), {'raw': _un(f, a.get('description', '')), 'v': _un(f, a.get('description', ''))}, {'raw': a.get('recommended_action', ''), 'v': a.get('recommended_action', '')}] for a in f.nsx.all('/api/v1/alarms?status=OPEN') + f.nsx.all('/api/v1/alarms?status=ACKNOWLEDGED')])      # 확인(ACK)만 한 알람도 아직 해결되지 않은 알람이다


def mcluster(f, x):
    j, rows = f.nsx.get('/api/v1/cluster/status'), []
    for k in ('mgmt_cluster_status', 'control_cluster_status'): rows.append([k, up(j.get(k, {}).get('status')), ''])
    for g in (j.get('detailed_cluster_status') or {}).get('groups', []): rows.append([g.get('group_type'), up(g.get('group_status')), ', '.join('%s=%s' % (m.get('member_fqdn') or m.get('member_ip'), m.get('member_status')) for m in g.get('members', []))])
    return T(['Component', 'State', 'Member'], rows)


VIEWS = {
    'mgr': [('cluster', 'Cluster status', mcluster), ('alarms', 'Open alarms', alarms)],
    'edge': [('cl', 'Edge cluster · HA', ecluster), ('numa', 'NUMA', lambda f, x: __import__('numa').edge(f, x)), ('perf', 'Per-core processing', perf), ('flow', 'Flow cache', flowc), ('pool', 'Memory pool', mempool), ('ports', 'Physical ports', eports), ('bfd', 'BFD', bfd), ('tun', 'TEP tunnels', tunnels), ('fs', 'Memory · Disk', efs), ('ctl', 'Manager · Controller connection', ectl), ('log', 'System log', elog)],
    'sr': [('bgp', 'BGP', bgp), ('fwd', 'Forwarding table', fwd), ('rt', 'Route', routes), ('arp', 'ARP', neigh)],
    'lif': [('rules', 'GFW · NAT rules', gfw_rules), ('drop', 'Interface counters', lifdrop)],
    'lb': [('vs', 'Virtual Servers', lb_vs), ('pool', 'Pool', lb_pool), ('hc', 'Member health checks', lb_hc), ('ses', 'Session table', lb_ses), ('per', 'Persistence', lb_persist), ('err', 'Error log', lb_err)],
    'host': [('bfd', 'TEP tunnels (BFD)', hbfd), ('numa', 'NUMA', lambda f, x: __import__('numa').host(f, x)), ('nic', 'NICs', H('localcli network nic list')), ('vmk', 'VMkernel', H('esxcfg-vmknic -l; localcli network ip netstack list')), ('route', 'Routing · ARP', H('localcli network ip route ipv4 list; echo; echo "TEP netstack (vxlan):"; localcli network ip route ipv4 list -N vxlan; localcli network ip neighbor list')), ('dvs', 'VDS', H('localcli network vswitch dvs vmware list')), ('seg', 'NSX segments', H('nsxcli -c "get logical-switches"')), ('filter', 'DFW filters', H('summarize-dvfilter')), ('vsip', 'DFW memory', H('vsipioctl getmeminfo')), ('conn', 'Host connection', H('localcli network ip connection list')), ('net', 'net-stats', H('net-stats -A -t WicQv -i 2', '2-second measurement')), ('stor', 'Storage paths', H('localcli storage core path list | grep -E "^   (Runtime Name|Device|State|Adapter)"; localcli storage nfs list; localcli iscsi session list 2>/dev/null')), ('fs', 'File systems', H('df -h; vdf -h | tail -25')), ('sys', 'Version · time · load', H('vmware -vl; localcli system ntp get; localcli system time get; localcli system process stats load get; uptime; localcli system maintenanceMode get')), ('vmklog', 'vmkernel.log', H('tail -n 300 /var/log/vmkernel.log', 'Last 300 lines (UTC)')), ('dfwlog', 'DFW log', H('tail -n 300 /var/log/dfwpktlogs.log', 'Only rules with logging enabled are recorded (UTC)'))],
    'vm': [],
    'vnic': [('rules', 'DFW rules', dfw_rules), ('fstat', 'DFW pass · drop', dfw_stat), ('sets', 'DFW address sets', dfw_set), ('port', 'Port details', vport)],
    'vmk': [('port', 'Port details', vport)], 'vmnic': [('nic', 'NIC details', nic)], 'pport': [],
}


import vmview as _vm
VIEWS['vm'] = _vm.VIEWS


def view(f, x, key):
    for k, t, fn in VIEWS.get(x['kind'], []):
        if k == key: return fn(f, x)
    raise ValueError('Unknown query item')


# Edge 코어 — DPDK(Datapath) 코어와 서비스 코어를 나누고, 서비스 코어를 쓰는 프로세스를 이름으로 묶는다
import time
CORE_CMD = r'''cat /proc/cmdline; echo @@; p() { grep "^cpu[0-9]" /proc/stat; echo @P; cat /proc/[0-9]*/stat 2>/dev/null; echo @@; }; FIRSTp; for i in $(pgrep -f 'bin/nginx -u'); do echo $i $(tr '\0' ' ' < /proc/$i/cmdline); done; echo @@; grep -E "^Mem(Total|Available)" /proc/meminfo'''
GROUP = [(r'^dp-fp', 'dp'), (r'^nginx', 'NSX LB (nginx)'), (r'^(lb-disp|nsx\.disp|W#\d)', 'NSX LB dispatcher'), (r'^(bgpd|zebra|watchfrr|bfdd|staticd|ospfd|mgmtd)', 'Routing (FRR)'), (r'^datapathd|^dp-', 'datapathd control threads'), (r'^(nsxa|nsx-edge|nsd|local-|nestdb|nsx-proxy|nsx-opsagent|nsx-agg|netopa|nsx-sha|python)', 'NSX agents'), (r'^(kni|ksoftirqd|kworker|rcu|migration|irq)', 'Kernel')]


def cores(f, x):
    import re as _r
    d = {'dp': [], 'svc': [], 'proc': [], 'root': False, 'why': ''}
    for z in next((w['CpuStats'] for w in js(f.cli2(x['ip'], 'get dataplane perfstats 1')) if 'CpuStats' in w), []):
        if str(z.get('usage'))[:1].isdigit(): d['dp'].append(dict({k: num(z.get(k)) for k in ('usage', 'rx', 'tx', 'slowpath', 'crypto', 'intercore', 'kni')}, core=int(z['core'])))
    dp = {z['core'] for z in d['dp']}
    old = f.snap.get(x['ip']); use = old and 3 < time.time() - old[0] < 90      # 앞 조회부터의 평균. 처음 한 번만 2초를 잰다
    try: o = f.ssh('edgeroot', x['ip']).run(CORE_CMD.replace('FIRST', '' if use else 'p; sleep 2; ')).split('@@\n')
    except Exception as e:
        d['why'] = str(e); return d
    iso = _r.search(r'isolcpus=([\d,-]+)', o[0]); d['root'] = True; d['iso'] = iso.group(1) if iso else ''
    def part(t):
        a, _, b = t.partition('@P\n'); c = {int(m[0]): list(map(int, m[1].split()[:8])) for m in _r.findall(r'^cpu(\d+)\s+(.*)$', a, _r.M)}; p = {}
        for l in b.splitlines():
            m = _r.match(r'(\d+) \((.*)\) \S (\d+) (.*)', l)
            if m: w = m.group(4).split(); p[int(m.group(1))] = (m.group(2), int(m.group(3)), int(w[9]) + int(w[10]), int(w[34]), int(w[19]))
        return c, p
    if use: c0, p0 = old[1]; c1, p1 = part(o[1])
    else: (c0, p0), (c1, p1) = part(o[1]), part(o[2])
    if not old or time.time() - old[0] > 3: f.snap[x['ip']] = (time.time(), (c1, p1))
    o = ['', '', ''] + o[2 if use else 3:]; d['span'] = round(time.time() - old[0]) if use else 2; tick = 0
    for k in sorted(c1):
        v = [b - a for a, b in zip(c0.get(k, c1[k]), c1[k])]; t = sum(v) or 1; tick = max(tick, t)
        if k not in dp: d['svc'].append({'core': k, 'usage': round(100 * (1 - (v[3] + v[4]) / t), 1), 'user': round(100 * (v[0] + v[1]) / t, 1), 'sys': round(100 * v[2] / t, 1), 'irq': round(100 * (v[5] + v[6]) / t, 1)})
    lbname = {y['lb']: y['name'] for y in x['children'] if y['kind'] == 'lb'}; owner = {}
    for l in o[3].splitlines():
        m = _r.match(r'(\d+) .*-u ([0-9a-f-]{36})', l)
        if m: owner[int(m.group(1))] = lbname.get(m.group(2), m.group(2)[:8])
    g = {}
    for i, (n, pp, t, cpu, st) in p1.items():
        if n in ('cat', 'sleep', 'bash', 'sh', 'grep', 'pgrep', 'tr') and i not in p0: continue
        b = p0.get(i); u = 100 * (t - (b[2] if b and b[4] == st else t)) / (tick or 1)
        if u <= 0: continue
        if cpu in dp: k = 'dp'
        elif n == 'datapathd': n, k = 'datapathd (including DPDK)', 'dp'
        else: k = next((v for e, v in GROUP if _r.match(e, n)), 'Other')
        o_ = owner.get(i) or owner.get(pp)
        d['proc'].append({'pid': i, 'name': n + (' — ' + o_ if o_ else ''), 'group': k, 'cpu': round(u, 1), 'core': cpu})
        if k != 'dp': g[k] = g.get(k, 0) + u
    d['proc'].sort(key=lambda z: -z['cpu']); d['proc'] = d['proc'][:40]; d['group'] = sorted(([k, round(v, 1)] for k, v in g.items()), key=lambda z: -z[1])
    rest = sum(z['usage'] for z in d['svc']) - sum(v for k, v in g.items())
    if rest > 1: d['group'].append(['Short-lived commands (including reads)', round(rest, 1)])
    m = dict(_r.findall(r'Mem(Total|Available):\s+(\d+)', o[4])); d['mem'] = round(100 * (1 - int(m['Available']) / int(m['Total'])), 1) if len(m) == 2 else None
    return d
