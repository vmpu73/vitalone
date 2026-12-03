"""Device Commands — Edge root(edge-appctl)와 ESX root에서 실행하는 조회 명령 목록과 허용 규칙.
목록에 없는 명령도 입력할 수 있지만, 허용한 프로그램의 읽기 동작만 통과한다. 셸 기호(; | & > ` $ 따옴표)는 막는다.
명령 이름과 출력 형식은 NSX 4.2.3 Edge VM, ESX 8.0.3에서 실측했다(tools/cmdlib/)."""
import json, os, re

E = '/var/run/vmware/edge/'
A = lambda s, rest: 'edge-appctl -t %s%s.ctl %s' % (E, s, rest)
D = lambda rest: A('dpd', rest)

# (기기, 분류, 명령, 설명). {이름}은 선택한 장비에서 읽은 값으로 채운다.
CAT = [
    ('edge', 'Datapath cores', D('cpuusage/show'), 'Usage, packets per second and poll rounds of each DPDK core'),
    ('edge', 'Datapath cores', D('lcore_conf/get'), 'Which NIC receive queues each DPDK core polls'),
    ('edge', 'Datapath cores', D('packet_queue/show'), 'Packets received per core, port and queue'),
    ('edge', 'Datapath cores', D('interrupt_stats/show'), 'How often each core switched between polling and interrupt mode'),
    ('edge', 'Datapath cores', D('slowpath/show stats'), 'Packets sent from the fast path to the slow path, per core'),
    ('edge', 'Datapath cores', D('intercore/show stats'), 'Packets handed between cores and enqueue errors'),
    ('edge', 'Flow cache and memory', D('flow_cache/mega/show'), 'Mega flow cache hits, misses and hit rate per core'),
    ('edge', 'Flow cache and memory', D('flow_cache/micro/show'), 'Micro flow cache hits, misses and hit rate per core'),
    ('edge', 'Flow cache and memory', D('flow_cache/config/show'), 'Flow cache settings'),
    ('edge', 'Flow cache and memory', D('mempool/show'), 'Packet buffer pools: size, in use and available'),
    ('edge', 'Flow cache and memory', D('mbuf_usage/show'), 'Packet buffers queued on each receive and transmit ring'),
    ('edge', 'Flow cache and memory', D('memory/show malloc_heap'), 'Datapath heap memory per NUMA socket'),
    ('edge', 'Ports and NICs', D('physical_port/show'), 'Fast path ports: link, speed, driver, MAC, offloads'),
    ('edge', 'Ports and NICs', D('physical_port/show {pport} stats'), 'Packet, byte, error and drop counters of one port'),
    ('edge', 'Ports and NICs', D('physical_port/show {pport} xstats'), 'Extended driver counters of one port, including queue drops'),
    ('edge', 'Ports and NICs', D('physical_port/show {pport} rss load'), 'How received traffic is spread over the queues of one port'),
    ('edge', 'Ports and NICs', D('bond/show'), 'Bonds and their member ports (Bare Metal Edge)'),
    ('edge', 'Ports and NICs', D('bond/stats'), 'Bond counters (Bare Metal Edge)'),
    ('edge', 'Overlay and BFD', D('vtep/show'), 'TEPs known to this Edge, local and remote'),
    ('edge', 'Overlay and BFD', D('tunnel_port/show'), 'Geneve tunnels: remote TEP, MTU, state'),
    ('edge', 'Overlay and BFD', D('bfd/show sessions'), 'BFD sessions of tunnels and routers with their state and diagnostics'),
    ('edge', 'Overlay and BFD', D('bfd/show sessions stats'), 'BFD sessions with packet counters'),
    ('edge', 'Overlay and BFD', D('pmtu_cache/show'), 'Path MTU learned per destination'),
    ('edge', 'Routing and HA', A('rcpm', 'bgp-neigh/show'), 'BGP neighbors configured on this Edge'),
    ('edge', 'Routing and HA', A('rcpm', 'ha-op-state/show'), 'Tier-0 HA operational state of this Edge'),
    ('edge', 'Routing and HA', A('rcpm', 'routing-state/show'), 'Routing state of this Edge'),
    ('edge', 'Routing and HA', A('nsxa', 'edge-cluster/show'), 'Edge cluster peers and the sessions between them'),
    ('edge', 'Routing and HA', D('neigh/show'), 'ARP and neighbor table of the datapath'),
    ('edge', 'Firewall and services', D('fw/show {lif} connections'), 'Gateway firewall connections on one interface'),
    ('edge', 'Firewall and services', D('fw/show {lif} rulestat'), 'Gateway firewall rule hit counters on one interface'),
    ('edge', 'Firewall and services', D('fw/show {lif} stats'), 'Gateway firewall counters on one interface'),
    ('edge', 'Firewall and services', D('dp/version'), 'Datapath version'),
    ('host', 'NUMA', 'sched-stats -t numa-pnode', 'Each NUMA node: memory, free memory and CPU load'),
    ('host', 'NUMA', 'sched-stats -t numa-clients', 'Each VM: home node and local and remote memory'),
    ('host', 'NUMA', 'sched-stats -t numa-migration', 'Each VM: how many times it moved between nodes, by reason'),
    ('host', 'NUMA', 'sched-stats -t numa-cnode', 'Each VM: time spent on each node'),
    ('host', 'NUMA', 'sched-stats -t numa-latency', 'Memory latency between NUMA nodes (hosts with more than one node)'),
    ('host', 'NUMA', 'sched-stats -t vcpu-node-run-times', 'Time each vCPU ran on each node'),
    ('host', 'NUMA', 'sched-stats -t ncpus', 'Packages, NUMA nodes, cores and threads'),
    ('host', 'NUMA', 'vsish -e get /config/Numa/intOpts/{numaopt}', 'Current and default value of one NUMA scheduler setting'),
    ('host', 'CPU and memory', 'sched-stats -t pcpu-load', 'Load of each physical CPU'),
    ('host', 'CPU and memory', 'sched-stats -t llc-load', 'Last level cache load'),
    ('host', 'CPU and memory', 'sched-stats -t vcpu-state-times', 'Run, ready, wait and co-stop time of each vCPU'),
    ('host', 'CPU and memory', 'sched-stats -t sys-service-stats', 'CPU used by host system services'),
    ('host', 'CPU and memory', 'sched-stats -t power-pstates', 'CPU power states (P-states)'),
    ('host', 'CPU and memory', 'memstats -r vm-stats', 'Memory of each VM: granted, consumed, ballooned, swapped'),
    ('host', 'CPU and memory', 'memstats -r comp-stats', 'Host memory: free, compressed, swapped'),
    ('host', 'NICs and ports', 'localcli network nic list', 'Physical NICs: driver, link, speed, MTU'),
    ('host', 'NICs and ports', 'localcli network nic stats get -n {vmnic}', 'Packet, error and drop counters of one NIC'),
    ('host', 'NICs and ports', 'localcli network nic ring current get -n {vmnic}', 'Current receive and transmit ring sizes of one NIC'),
    ('host', 'NICs and ports', 'localcli network nic ring preset get -n {vmnic}', 'Largest ring sizes the NIC supports'),
    ('host', 'NICs and ports', 'vsish -e get /net/pNics/{vmnic}/stats', 'Driver counters of one NIC, including ring full drops'),
    ('host', 'NICs and ports', 'net-stats -l', 'Ports on the host switches and what is connected to each'),
    ('host', 'NICs and ports', 'net-stats -p {port} -t WwQqih -i 5 -n 1', 'Rates, queue and interrupt stats of one port over 5 seconds'),
    ('host', 'NICs and ports', 'net-stats -A -t vW -i 5 -n 1', 'Rates of every port over 5 seconds'),
    ('host', 'Distributed firewall', 'summarize-dvfilter', 'Filters attached to each VM port, including the DFW filter names'),
    ('host', 'Distributed firewall', 'vsipioctl getfilters', 'DFW filters on this host'),
    ('host', 'Distributed firewall', 'vsipioctl getrules -f {filter}', 'DFW rules applied to one vNIC'),
    ('host', 'Distributed firewall', 'vsipioctl getaddrsets -f {filter}', 'Address sets used by the rules of one vNIC'),
    ('host', 'Distributed firewall', 'vsipioctl getflows -f {filter}', 'Connections tracked by the DFW on one vNIC'),
    ('host', 'Distributed firewall', 'vsipioctl getfilterstat -f {filter}', 'DFW counters of one vNIC'),
    ('host', 'Distributed firewall', 'vsipioctl getmeminfo', 'DFW memory use on this host'),
    ('host', 'Overlay and TEP', 'localcli network ip interface list', 'VMkernel interfaces with their netstack, MTU and port group'),
    ('host', 'Overlay and TEP', 'localcli network ip interface ipv4 get', 'VMkernel IPv4 addresses'),
    ('host', 'Overlay and TEP', 'localcli network ip route ipv4 list -N vxlan', 'Routes of the TEP netstack'),
    ('host', 'Overlay and TEP', 'localcli network ip neighbor list -N vxlan', 'ARP table of the TEP netstack'),
    ('host', 'Overlay and TEP', 'vmkping -I {tep} -S vxlan -d -s 1572 -c 3 {ip}', 'Geneve MTU test to another TEP: 1572 bytes without fragmentation'),
    ('host', 'Overlay and TEP', 'nsxdp-cli bfd sessions list', 'BFD sessions of the host tunnels'),
    ('host', 'Overlay and TEP', 'nsxdp-cli vswitch instance list', 'NSX switches on the host and their ports'),
]

ARGS = {'pport': 'Edge fast path port', 'lif': 'Gateway interface', 'vmnic': 'Physical NIC', 'port': 'Switch port', 'filter': 'DFW filter of a vNIC',
        'tep': 'TEP VMkernel interface', 'ip': 'IP address of another TEP', 'numaopt': 'NUMA setting'}
NUMAOPT = ['LocalityWeightActionAffinity', 'LocalityWeightMem', 'MigThreshold', 'MigImbalanceThreshold', 'MinMigInterval', 'RebalanceEnable', 'PageMigEnable', 'MonMigEnable', 'PreferHT', 'CoreCapRatioPct']

SAFE = re.compile(r'^[A-Za-z0-9_.:/,=@+%-]{1,200}$')
READ = re.compile(r'^(show|get|list|stats|xstats|version|status|state|table|lookup|match|help)([-_]?\w*)$')
BAD = re.compile(r'set|clear|reset|start|stop|dump|add|del|remove|flush|load|push|update|trigger|inject|enable|disable|quit|exit|test|notify|garp|span|walk', re.I)
ARGBAD = {'set', 'clear', 'reset', 'start', 'stop', 'add', 'del', 'delete', 'remove', 'flush', 'enable', 'disable', 'dump'}
SOCK = ('dpd', 'nsxa', 'rcpm', 'dhcp')
SCHED = {'vcpu-state-times', 'vcpu-run-times', 'vcpu-state-counts', 'vcpu-run-states', 'vcpu-alloc', 'vcpu-migration-stats', 'vcpu-load', 'vcpu-comminfo', 'vcpu-node-run-times', 'ncpus', 'cpu', 'pcpu-stats', 'pcpu-load', 'llc-load', 'qos-monitor', 'qos-enforcement', 'overhead-histo', 'sys-service-stats', 'run-state-histo', 'wait-state-histo', 'groups', 'power-pstates', 'power-cstates', 'numa-clients', 'numa-migration', 'numa-cnode', 'numa-pnode', 'numa-latency', 'numa-global'}
MEMR = {'group-stats', 'vm-stats', 'uw-stats', 'buddy-stats', 'pshare-stats', 'swap-stats', 'comp-stats', 'lpool-stats', 'heap-stats', 'slab-stats', 'guest-stats', 'zip-stats', 'lpage-stats', 'mpage-stats', 'hw-stats'}
VSIP = {'getfilters', 'getfwconfig', 'getrules', 'getrule', 'getmpsrules', 'getaddrsets', 'getaddrset', 'getcontainers', 'getcontainer', 'getflows', 'getdiscoveredips', 'getconncount', 'getconnections', 'getmeminfo', 'getfilterstat', 'getfilterstats', 'getfloodstat', 'getsisvmstats', 'getsistatus', 'help'}
NSXDP_VERB = {'get', 'list', 'stats', 'status', 'get-counters', 'processed-get'}
try: NSXDP = {p for p, _ in json.load(open(os.path.join(os.path.dirname(__file__), 'nsxdp_leaves.json')))}
except (OSError, ValueError): NSXDP = set()
EDGE_FIXED = {'top -b -n 1', 'free -m', 'df -h', 'uptime', 'cat /proc/meminfo', 'cat /proc/cpuinfo', 'ip -s link', 'ip addr'}
HOST_FIXED = {'vmware -v', 'uptime', 'vdf -h', 'summarize-dvfilter'}


def _flags(w, ok, num=None):
    """ok: 값이 없는 옵션, num: 값을 받는 옵션 {이름: (최소, 최대)} 또는 None(아무 값)"""
    i = 0; num = num or {}
    while i < len(w):
        x = w[i]
        if x in ok: i += 1
        elif x in num:
            if i + 1 >= len(w): raise ValueError('%s needs a value' % x)
            r = num[x]
            if r and not (w[i + 1].isdigit() and r[0] <= int(w[i + 1]) <= r[1]): raise ValueError('%s takes a number from %d to %d' % (x, r[0], r[1]))
            i += 2
        else: raise ValueError('Option not allowed: %s' % x)


def check(dev, cmd):
    """허용하면 정리한 명령을, 아니면 ValueError"""
    c = ' '.join(cmd.split())
    if not c: raise ValueError('Enter a command, or pick one from the list')
    w = c.split(' ')
    if any(not SAFE.match(x) for x in w): raise ValueError('Quotes, pipes, redirection and other shell characters are not allowed. Use the terminal for those')
    if '{' in c: raise ValueError('Fill in the value marked with { }')
    if dev == 'edge':
        if c in EDGE_FIXED: return c
        if w[0] != 'edge-appctl': raise ValueError('Only edge-appctl and a few system commands (top, free, df) are allowed on the Edge here')
        if len(w) < 4 or w[1] != '-t' or not re.match(r'^%s(%s)\.ctl$' % (re.escape(E), '|'.join(SOCK)), w[2]): raise ValueError('Use edge-appctl -t /var/run/vmware/edge/<dpd|nsxa|rcpm|dhcp>.ctl <command>')
        a = w[3].rsplit('/', 1)[-1]
        if not READ.match(a) or BAD.search(w[3]) or any(x.lower() in ARGBAD for x in w[4:]): raise ValueError('Only read actions (show, get, stats, version) are allowed here: %s' % w[3])
        return c
    if c in HOST_FIXED: return c
    p, r = w[0], w[1:]
    if p == 'sched-stats':
        if len(r) < 2 or r[0] != '-t' or r[1] not in SCHED: raise ValueError('Use sched-stats -t <type>, for example numa-clients')
        _flags(r[2:], (), {'-w': None, '-g': None, '-p': None, '-l': None}); return c
    if p == 'memstats':
        if len(r) < 2 or r[0] != '-r' or r[1] not in MEMR: raise ValueError('Use memstats -r <report>, for example vm-stats')
        _flags(r[2:], ('-v',), {'-s': None, '-u': None}); return c
    if p == 'vsish':
        if len(r) != 3 or r[0] != '-e' or r[1] not in ('get', 'cat', 'ls') or '..' in r[2] or not r[2].startswith('/'): raise ValueError('Use vsish -e get|cat|ls /path')
        return c
    if p == 'net-stats':
        _flags(r, ('-l', '-L', '-a', '-A', '-F', '-s', '-I'), {'-i': (1, 30), '-n': (1, 5), '-t': None, '-p': None, '-S': None, '-N': None, '-V': None, '-D': None}); return c
    if p == 'vsipioctl':
        if not r or r[0] not in VSIP: raise ValueError('Only vsipioctl get commands are allowed here')
        return c
    if p == 'localcli':
        ns = [x for x in r if not x.startswith('-')]
        k = next((i for i, x in enumerate(r) if x.startswith('-')), len(r))
        if not k or r[k - 1] not in ('get', 'list'): raise ValueError('Only localcli get and list commands are allowed here')
        if any(x in ('set', 'add', 'remove', 'kill', 'reboot', 'shutdown') for x in ns): raise ValueError('Only localcli get and list commands are allowed here')
        return c
    if p == 'nsxdp-cli':
        k = next((i for i, x in enumerate(r) if x.startswith('-')), len(r)); path = ' '.join(r[:k])
        if path not in NSXDP and NSXDP or not r[:k] or r[k - 1] not in NSXDP_VERB: raise ValueError('Only nsxdp-cli get, list and stats commands are allowed here')
        return c
    if p == 'vmkping':
        ip = r[-1] if r else ''
        if not re.match(r'^[0-9a-fA-F:.]+$', ip): raise ValueError('Put the destination IP address last')
        _flags(r[:-1], ('-d', '-4', '-6'), {'-I': None, '-S': None, '-s': (1, 9000), '-c': (1, 5), '-W': (1, 5)}); return c
    raise ValueError('This program is not in the allowed list: %s. Allowed: sched-stats, memstats, vsish, net-stats, vsipioctl, localcli, nsxdp-cli, vmkping, summarize-dvfilter. Use the terminal for others' % p)


GATHER = 'localcli network nic list; echo @@; localcli network ip interface list; echo @@; localcli network ip interface ipv4 get; echo @@; summarize-dvfilter; echo @@; net-stats -l; echo @@; localcli network ip neighbor list -N vxlan'


def host_args(out):
    """인자 자동 채움: GATHER 출력에서 vmnic, vmk, 포트, DFW 필터"""
    p = (out.split('@@') + [''] * 6)[:6]
    nic = [[w[0], '%s · %s · %s Mbps · MTU %s' % (w[2], w[4], w[5], w[8])] for w in (l.split() for l in p[0].splitlines()) if w and w[0].startswith('vmnic') and len(w) > 8]
    ns = dict(re.findall(r'^(vmk\d+):\s*\n(?:.*\n)*?\s+Netstack Instance: (\S+)', p[1], re.M))
    ip4 = {w[0]: w[1] for w in (l.split() for l in p[2].splitlines()) if w and w[0].startswith('vmk') and len(w) > 1}
    tep = [[k, '%s · %s' % (ip4.get(k, ''), v)] for k, v in ns.items() if v == 'vxlan']
    flt, world = [], ''
    for l in p[3].splitlines():
        m = re.match(r'^world (\d+) vmm0:(\S+)', l)
        if m: world = m.group(2); continue
        m = re.match(r'^\s+name: (nic-\d+-eth\d+-vmware-sfw\.\d+)', l)
        if m and world: flt.append([m.group(1), world])
    port = [[w[0], '%s · %s' % (w[-1], w[3])] for w in (l.split() for l in p[4].splitlines()) if w and w[0].isdigit() and len(w) >= 6]
    return {'vmnic': nic, 'tep': tep, 'filter': flt, 'port': port, 'numaopt': [[o, ''] for o in NUMAOPT], 'ip': [[w[0], 'Remote TEP · %s' % w[-1]] for w in (l.split() for l in p[5].splitlines()) if w and re.match(r'^\d+\.\d+\.\d+\.\d+$', w[0])]}
