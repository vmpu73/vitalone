"""대상별 상세 조회. 명령은 모두 읽기 전용이며 대상 값은 NSX · 장비에서 읽어 검증한 것만 쓴다."""
import re
from devices import js, num


def T(cols, rows, n=(), note=''): return {'cols': cols, 'rows': rows, 'num': list(n), 'note': note}
def R(text, note=''): return {'raw': text.strip() or '(출력 없음)', 'note': note}
def up(s): return {'!': 'ok' if str(s).lower() in ('up', 'estab', 'established', 'active', 'connected', 'running', 'stable', 'reach', 'perm') else 'bad', 'v': str(s)}


def bgp_rows(f, ip, sr):
    out = []
    for af, v in js(f.cli(ip, 'get logical-router %s bgp neighbor summary | json' % sr)).items():
        if not isinstance(v, dict): continue
        for n, p in (v.get('peers') or {}).items(): out.append((af, n, p.get('remoteAs'), p.get('state'), p.get('peerUptime'), (p.get('peerBfdStatus') or {}).get('status', '미사용'), p.get('pfxRcd'), p.get('pfxSnt'), v.get('as')))
    return out


def bgp(f, x):
    r = bgp_rows(f, x['edge'], x['sr']); return T(['AF', 'Neighbor', 'Remote AS', '상태', '유지 시간', 'BFD', '받은 Prefix', '보낸 Prefix', 'Local AS'], [[a, n, b, up(s), t, up(d) if d != '미사용' else d, i, o, l] for a, n, b, s, t, d, i, o, l in r], (6, 7))


def routes(f, x):
    rows = []
    for p, v in js(f.cli(x['edge'], 'get logical-router %s route | json' % x['sr'], timeout=90)).items():
        if not isinstance(v, list): continue
        for e in v:
            for h in e.get('nexthops') or [{}]: rows.append([p, {'b': 'BGP', 'c': '직접 연결', 's': 'Static', 't0c': 'T0 Connected', 't1c': 'T1 Connected', 't1l': 'T1 LB VIP', 't1n': 'T1 NAT', 't0n': 'T0 NAT', 't1ls': 'T1 LB SNAT', 'o': 'OSPF'}.get(e.get('protocol'), e.get('protocol')), h.get('ip', ''), h.get('interfaceName', ''), e.get('distance', ''), e.get('metric', ''), '선택' if e.get('destSelected') else ''])
            if len(rows) > 5000: return T(['Prefix', '종류', 'Next Hop', '인터페이스', 'AD', 'Metric', ''], rows, (4, 5), '5,000개에서 잘랐습니다')
    return T(['Prefix', '종류', 'Next Hop', '인터페이스', 'AD', 'Metric', ''], rows, (4, 5))


def fwd(f, x):
    rows, pre = [], ''
    for l in f.cli(x['edge'], 'get logical-router %s forwarding' % x['sr'], timeout=90).splitlines():
        m = re.match(r'(\S*/\d+|\s{8,})\s*([0-9a-f.:]*)\s+(\w+)?\s+([0-9a-f-]{36})\s*(\S*)', l)
        if m: pre = m.group(1).strip() or pre; rows.append([pre, m.group(2), f.lif_name(m.group(4)), m.group(5)])
    return T(['Prefix', 'Gateway', '인터페이스', 'Gateway MAC'], rows[:5000])


def neigh(f, x):
    rows = []
    for v in js(f.cli(x['edge'], 'get logical-router %s neighbor | json' % x['sr'])).values():
        for a in (v.get('arp') or []) if isinstance(v, dict) else []: rows.append([a.get('ip'), a.get('mac'), a.get('state'), f.lif_name(a.get('ifuuid', '')), (a.get('stats') or {}).get('solicit_out_fail', ''), a.get('last event', '')])
    return T(['IP', 'MAC', '상태', '인터페이스', 'ARP 요청 실패', '마지막 변화(UTC)'], rows, (4,))


def bfd(f, x):
    r = js(f.cli(x['ip'], 'get bfd-sessions | json')); return T(['종류', 'Local', 'Remote', '상태', '캡슐화', '간격(ms)', '진단', '마지막 Down(UTC)', '마지막 Up(UTC)'], [[b.get('session_type') or b.get('intf_type'), b.get('local_address'), b.get('remote_address'), up(b.get('state')), b.get('encap'), b.get('rx_interval'), b.get('diag'), b.get('last_down_time', ''), b.get('last_up_time', '')] for b in r], (5,))


def tunnels(f, x): return T(['Encap', 'Local TEP', 'Remote TEP', 'MTU', '관리 상태', '수신 패킷', '송신 패킷', '수신 드롭', '송신 드롭'], [[t.get('encap'), t.get('local-vtep-ip'), t.get('remote-vtep-ip'), t.get('mtu'), up(t.get('admin')), t['stats'].get('rx_pkts'), t['stats'].get('tx_pkts'), t['stats'].get('rx_drops'), t['stats'].get('tx_drops')] for t in js(f.cli(x['ip'], 'get tunnel-ports | json'))], (3, 5, 6, 7, 8), '드롭은 부팅 뒤 누적값입니다')


def ecluster(f, x):
    j = js(f.cli(x['ip'], 'get edge-cluster status | json')); rows = [['노드 상태', up(j.get('node_status'))], ['Edge HA', '%s (%s UTC부터)' % (j.get('ha_state'), j.get('ha_state_since'))], ['관리 상태', up(j.get('admin_state'))], ['VTEP', up(j.get('vtep_state'))], ['Overlay', up(j.get('overlay_network'))]] + [[k, up(v)] for k, v in (j.get('service_status') or {}).items()]
    for p in j.get('peers', []): rows += [['상대 Edge %s' % s.get('remote_ip'), up(s.get('state'))] for s in p.get('sessions', [])] + ([['상대 Edge 마지막 Down(UTC)', p['last_down_time']]] if p.get('last_down_time') else [])
    return T(['항목', '값'], rows)


def perf(f, x):
    p = js(f.cli(x['ip'], 'get dataplane perfstats 2')); c = next((z['CpuStats'] for z in p if 'CpuStats' in z), [])
    return T(['코어', '사용률', '수신 pps', '송신 pps', 'slowpath pps', 'crypto pps', 'intercore pps', 'kni pps', '폴링당 패킷'], [[z.get('core')] + [num(z.get(k)) if str(z.get(k))[:1].isdigit() else 'n/a' for k in ('usage', 'rx', 'tx', 'slowpath', 'crypto', 'intercore', 'kni', 'rx_pkts/pollround')] for z in c], range(1, 9), '2초 측정값. slowpath는 새 연결처럼 fast path로 처리하지 못한 패킷입니다')


def flowc(f, x):
    rows = []
    for k, v in js(f.cli(x['ip'], 'get dataplane flow-cache stats | json')).items():
        for z in v if isinstance(v, list) else []: rows.append([k, z.get('core'), z.get('active'), z.get('hit_rate'), z.get('hits'), z.get('misses'), z.get('insertions'), z.get('skipped'), z.get('max_seen_percentage') and round(z['max_seen_percentage'], 1)])
    return T(['캐시', '코어', '사용', '적중률', 'hits', 'misses', 'insertions', 'skipped', '최대 사용 %'], rows, (4, 5, 6, 7, 8), 'hits · misses는 누적값입니다')


def mempool(f, x): return T(['메모리 풀', '크기', '사용 중', '사용 %', '설명'], [[z['name'], z['size'], z['in_use_count'], round(100 * z['in_use_count'] / z['size'], 1) if z.get('size') else 0, z.get('description', '')] for z in js(f.cli(x['ip'], 'get dataplane memory stats | json'))], (1, 2, 3))
def efs(f, x): return R(f.cli(x['ip'], 'get memory-stats').split('SwapCached')[0] + '\n' + f.cli(x['ip'], 'get filesystem-stats'))
def ectl(f, x): return R('[Manager]\n' + f.cli(x['ip'], 'get managers') + '\n[Controller]\n' + f.cli(x['ip'], 'get controllers'))
def elog(f, x): return R(f.ssh('edgeroot', x['ip']).run("tail -n 300 /var/log/syslog | grep -vE 'level=\"(INFO|DEBUG)\"'"), '최근 300줄 중 INFO · DEBUG 제외(UTC)')
def eports(f, x): return T(['포트', '링크', '속도', 'Duplex', 'MAC', '수신 오류', '수신 누락', '버퍼 부족', '송신 드롭'], [[p.get('name'), up(p.get('link', p.get('link_status', '?'))), p.get('speed', ''), p.get('duplex', ''), p.get('mac', '')] + [s.get(k, '') for k in ('rx_errors', 'rx_misses', 'rx_nombufs', 'tx_drops')] for p in js(f.cli(x['ip'], 'get physical-ports | json')) for s in [f.pstat(x['ip'], p)]], (5, 6, 7, 8), '오류 · 드롭은 누적값입니다')


def gfw_rules(f, x):
    if not x.get('gfw'): return T(['룰'], [], (), '이 인터페이스에는 게이트웨이 방화벽과 NAT가 적용되지 않습니다')
    j = js(f.cli(x['edge'], 'get firewall %s ruleset rules | json' % x['lif'])); st, cur = {}, None
    for l in f.cli(x['edge'], 'get firewall %s ruleset stats' % x['lif']).splitlines():
        m = re.match(r'\s*(Rule ID|Hits|Active connections|Input packets|Output packets|Evaluations)\s*:\s*(\d+)', l)
        if m:
            if m.group(1) == 'Rule ID': cur = st.setdefault(m.group(2), {})
            elif cur is not None: cur[m.group(1)] = int(m.group(2))
    rows = []
    for k, t in (('dnat', 'DNAT'), ('snat', 'SNAT'), ('firewall', 'FW')):
        for r in j.get(k) or []: s = st.get(str(r.get('ruleid')), {}); a = re.search(r'\b(accept|drop|reject|block|pass)\b', r.get('rule', '')); rows.append([t, r.get('ruleid'), r.get('rule'), {'!': 'bad', 'v': a.group(1)} if a and a.group(1) in ('drop', 'reject', 'block') else (a.group(1) if a else ''), s.get('Hits', ''), s.get('Active connections', ''), s.get('Input packets', ''), s.get('Output packets', '')])
    return T(['종류', '룰 ID', '룰', '동작', 'Hits', '활성 연결', '수신 패킷', '송신 패킷'], rows, (4, 5, 6, 7), 'Edge에 실제로 적용된 룰입니다')


def lifdrop(f, x):
    for v in js(f.cli(x['edge'], 'get logical-router %s interfaces | json' % x['sr'])).values():
        for p in v.get('ports', []):
            if p.get('ifuuid') == x['lif']: return T(['카운터', '누적값'], [[k, {'!': 'bad', 'v': n} if 'drop' in k and n else n] for k, n in sorted(p['stats'].items(), key=lambda z: (not ('drop' in z[0] and z[1]), z[0])) if n or 'drop' not in k], (1,), '0인 드롭 항목은 생략했습니다')
    return T(['카운터', '누적값'], [])


def blocks(t, head): return [dict((k.strip(), v.strip()) for k, _, v in (l.partition(':') for l in b.splitlines()) if v) for b in re.split(r'(?m)^%s\s*$' % head, t)[1:]]
def lb_vs(f, x): return T(['가상 서버', 'VIP', '포트', '상태'], [[b.get('Display-Name'), b.get('IP'), b.get('Port'), up(b.get('Status'))] for b in blocks(f.cli(x['edge'], 'get load-balancer %s virtual-servers status' % x['lb']), 'Virtual Server')])
def lb_pool(f, x): return T(['Pool', '상태', '멤버', 'Up', 'Backup Up'], [[b.get('Display-Name'), up(b.get('Status')), b.get('Members'), b.get('Primary-UP-No'), b.get('Backup-UP-No')] for b in blocks(f.cli(x['edge'], 'get load-balancer %s pools status' % x['lb']), 'Pool')], (2, 3, 4))
def lb_hc(f, x):
    rows = []
    for l in f.cli(x['edge'], 'get load-balancer %s health-check-table' % x['lb']).splitlines():
        m = re.match(r'\w+\s+\S+\s+(\w+)\s+(\S+:\d+)\s+(up|down|\w+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\w{3} +\d+ \S+)\s+(\w{3} +\d+ \S+)\s*(.*)', l)
        if m: rows.append([m.group(2), m.group(1), up(m.group(3)), m.group(4), m.group(5), m.group(7), m.group(8), m.group(9).strip()])
    return T(['멤버', '검사', '상태', '연속 성공', '연속 실패', '검사 시각(UTC)', '상태 변화(UTC)', '사유 · 응답 코드'], rows, (3, 4))
def lb_ses(f, x): return R(f.cli(x['edge'], 'get load-balancer %s session-tables' % x['lb'], timeout=90), '현재 LB가 처리 중인 세션(C=Client, V=VIP, S=SNAT, D=서버)')
def lb_err(f, x): return R(f.ssh('edge', x['edge']).run('get load-balancer %s error-log' % x['lb'], timeout=60)[-20000:])
def lb_persist(f, x): return R(f.cli(x['edge'], 'get load-balancer %s persistence-tables' % x['lb'], timeout=60))


def H(cmd, note='', key='ip'): return lambda f, x: R(f.ssh('host', x[key]).run(cmd, timeout=60), note)


def hbfd(f, x):
    rows = []
    for l in f.ssh('host', x['ip']).run('nsxdp-cli bfd sessions list').splitlines():
        c = re.split(r'\s{2,}', l.strip())
        if len(c) >= 10 and re.match(r'\d+\.', c[0]): rows.append([c[1], c[0], up(c[6]), c[7], c[9], c[4], c[5]])
    return T(['Local TEP', 'Remote TEP', '상태', '진단', 'Flap', '수신', '송신'], rows, (4, 5, 6))


def dfw_rules(f, x): return R(f.ssh('host', x['host']).run('vsipioctl getrules -f %s' % x['filter']), '이 vNIC에 실제로 적용된 DFW 룰입니다') if x.get('filter') else R('이 vNIC에는 DFW 필터가 없습니다')
def dfw_stat(f, x): return R(f.ssh('host', x['host']).run('vsipioctl getfilterstat -f %s; vsipioctl getconncount -f %s' % (x['filter'], x['filter']))) if x.get('filter') else R('이 vNIC에는 DFW 필터가 없습니다')
def dfw_set(f, x): return R(f.ssh('host', x['host']).run('vsipioctl getaddrsets -f %s' % x['filter'])) if x.get('filter') else R('이 vNIC에는 DFW 필터가 없습니다')
def vport(f, x): b = '/net/portsets/%s/ports/%s/' % (x['portset'], x['port']); return R(f.ssh('host', x['host']).run(''.join('vsish -e cat %s%s 2>/dev/null; ' % (b, z) for z in ('status', 'stats', 'clientStats', 'vmxnet3/rxSummary', 'vmxnet3/txSummary'))), '누적값')
def nic(f, x): return R(f.ssh('host', x['host']).run('esxcli network nic get -n %s; esxcli network nic stats get -n %s; esxcli network nic ring current get -n %s; esxcli network nic ring preset get -n %s' % ((x['name'],) * 4)), '누적값')
def alarms(f, x=None): return T(['심각도', '기능', '알람', '대상', '내용', '권장 조치'], [[{'!': 'bad' if a.get('severity') in ('CRITICAL', 'HIGH') else 'warn', 'v': a.get('severity')}, a.get('feature_display_name'), a.get('event_type_display_name'), a.get('node_display_name') or a.get('entity_id', ''), a.get('description', ''), a.get('recommended_action', '')] for a in f.nsx.all('/api/v1/alarms?status=OPEN')])


def mcluster(f, x):
    j, rows = f.nsx.get('/api/v1/cluster/status'), []
    for k in ('mgmt_cluster_status', 'control_cluster_status'): rows.append([k, up(j.get(k, {}).get('status')), ''])
    for g in (j.get('detailed_cluster_status') or {}).get('groups', []): rows.append([g.get('group_type'), up(g.get('group_status')), ', '.join('%s=%s' % (m.get('member_fqdn') or m.get('member_ip'), m.get('member_status')) for m in g.get('members', []))])
    return T(['구성 요소', '상태', '멤버'], rows)


VIEWS = {
    'mgr': [('cluster', '클러스터 상태', mcluster), ('alarms', '열린 알람', alarms)],
    'edge': [('cl', 'Edge 클러스터 · HA', ecluster), ('perf', '코어별 처리', perf), ('flow', 'Flow cache', flowc), ('pool', '메모리 풀', mempool), ('ports', '물리 포트', eports), ('bfd', 'BFD', bfd), ('tun', 'TEP 터널', tunnels), ('fs', '메모리 · 디스크', efs), ('ctl', 'Manager · Controller 연결', ectl), ('log', '시스템 로그', elog)],
    'sr': [('bgp', 'BGP', bgp), ('fwd', 'Forwarding table', fwd), ('rt', 'Route', routes), ('arp', 'ARP', neigh)],
    'lif': [('rules', 'GFW · NAT 룰', gfw_rules), ('drop', '인터페이스 카운터', lifdrop)],
    'lb': [('vs', '가상 서버', lb_vs), ('pool', 'Pool', lb_pool), ('hc', '멤버 상태 검사', lb_hc), ('ses', '세션 테이블', lb_ses), ('per', 'Persistence', lb_persist), ('err', '오류 로그', lb_err)],
    'host': [('bfd', 'TEP 터널(BFD)', hbfd), ('nic', 'NIC 목록', H('esxcli network nic list')), ('vmk', 'VMkernel', H('esxcfg-vmknic -l; esxcli network ip netstack list')), ('route', '라우팅 · ARP', H('esxcli network ip route ipv4 list; esxcli network ip neighbor list')), ('dvs', 'VDS', H('esxcli network vswitch dvs vmware list')), ('seg', 'NSX 세그먼트', H('nsxcli -c "get logical-switches"')), ('filter', 'DFW 필터', H('summarize-dvfilter')), ('vsip', 'DFW 메모리', H('vsipioctl getmeminfo')), ('conn', '호스트 연결', H('esxcli network ip connection list')), ('net', 'net-stats', H('net-stats -A -t WicQv -i 2', '2초 측정값')), ('stor', '스토리지 경로', H('esxcli storage core path list | grep -E "^   (Runtime Name|Device|State|Adapter)"; esxcli storage nfs list; esxcli iscsi session list 2>/dev/null')), ('fs', '파일 시스템', H('df -h; vdf -h | tail -25')), ('sys', '버전 · 시각 · 부하', H('vmware -vl; esxcli system ntp get; esxcli system time get; esxcli system process stats load get; uptime; esxcli system maintenanceMode get')), ('vmklog', 'vmkernel.log', H('tail -n 300 /var/log/vmkernel.log', '최근 300줄(UTC)')), ('dfwlog', 'DFW 로그', H('tail -n 300 /var/log/dfwpktlogs.log', '로깅을 켠 룰만 남습니다(UTC)'))],
    'vm': [],
    'vnic': [('rules', 'DFW 룰', dfw_rules), ('fstat', 'DFW 통과 · 차단', dfw_stat), ('sets', 'DFW 주소 집합', dfw_set), ('port', '포트 상세', vport)],
    'vmk': [('port', '포트 상세', vport)], 'vmnic': [('nic', 'NIC 상세', nic)], 'pport': [],
}


def view(f, x, key):
    for k, t, fn in VIEWS.get(x['kind'], []):
        if k == key: return fn(f, x)
    raise ValueError('없는 조회 항목입니다')


# Edge 코어 — DPDK(Datapath) 코어와 서비스 코어를 나누고, 서비스 코어를 쓰는 프로세스를 이름으로 묶는다
import time
CORE_CMD = r'''cat /proc/cmdline; echo @@; p() { grep "^cpu[0-9]" /proc/stat; echo @P; cat /proc/[0-9]*/stat 2>/dev/null; echo @@; }; FIRSTp; for i in $(pgrep -f 'bin/nginx -u'); do echo $i $(tr '\0' ' ' < /proc/$i/cmdline); done; echo @@; grep -E "^Mem(Total|Available)" /proc/meminfo'''
GROUP = [(r'^dp-fp', 'dp'), (r'^nginx', 'NSX LB (nginx)'), (r'^(lb-disp|nsx\.disp|W#\d)', 'NSX LB dispatcher'), (r'^(bgpd|zebra|watchfrr|bfdd|staticd|ospfd|mgmtd)', '라우팅 (FRR)'), (r'^datapathd|^dp-', 'datapathd 제어 스레드'), (r'^(nsxa|nsx-edge|nsd|local-|nestdb|nsx-proxy|nsx-opsagent|nsx-agg|netopa|nsx-sha|python)', 'NSX 에이전트'), (r'^(kni|ksoftirqd|kworker|rcu|migration|irq)', '커널')]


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
        elif n == 'datapathd': n, k = 'datapathd(DPDK 포함)', 'dp'
        else: k = next((v for e, v in GROUP if _r.match(e, n)), '기타')
        o_ = owner.get(i) or owner.get(pp)
        d['proc'].append({'pid': i, 'name': n + (' — ' + o_ if o_ else ''), 'group': k, 'cpu': round(u, 1), 'core': cpu})
        if k != 'dp': g[k] = g.get(k, 0) + u
    d['proc'].sort(key=lambda z: -z['cpu']); d['proc'] = d['proc'][:40]; d['group'] = sorted(([k, round(v, 1)] for k, v in g.items()), key=lambda z: -z[1])
    rest = sum(z['usage'] for z in d['svc']) - sum(v for k, v in g.items())
    if rest > 1: d['group'].append(['짧게 실행된 명령(조회 포함)', round(rest, 1)])
    m = dict(_r.findall(r'Mem(Total|Available):\s+(\d+)', o[4])); d['mem'] = round(100 * (1 - int(m['Available']) / int(m['Total'])), 1) if len(m) == 2 else None
    return d
