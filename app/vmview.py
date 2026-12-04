"""VM 상세 — 구성, 최근 5분 성능, NUMA, vNIC · DFW, 이벤트, vmware.log.
vCenter가 있으면 vCenter에서 읽고(장비 접속 없음), 없으면 호스트에 로그인해 읽기 전용 명령으로 읽는다.
호스트에 파일을 만들지 않고, 명령은 정해진 시간 안에 끝난다."""
import re, shlex, time, json
from inspect_ import T, R

XT = '{http://www.w3.org/2001/XMLSchema-instance}type'
V = lambda s, v: {'!': s, 'v': v}


def host_of(f, x):
    for h in f.tree_['hosts']:
        if any(c is x or c.get('id') == x['id'] for c in h.get('children', [])): return h
    return None


def need_host(f, x, why):
    h = host_of(f, x)
    if not h: raise RuntimeError('The host of this VM is not known. Select Sync, then try again')
    if h.get('down'): raise RuntimeError('Host %s is %s, so %s cannot be read' % (h['name'], h['down'], why))
    if h.get('nonsx') and not f.can('host', h['ip']): raise RuntimeError('ESX root login required (%s) to read %s' % (h['ip'], why))
    return h, f.ssh('host', h['ip'])


def vc_el(vc, typ, mo, paths):
    """한 객체의 속성을 XML 요소 그대로 읽는다(목록 · 하위 구조가 있는 속성용)."""
    from xml.sax.saxutils import escape
    with vc.lock:
        if not vc.s: vc.login()
        q = '<specSet><propSet><type>%s</type>%s</propSet><objectSet><obj type="%s">%s</obj></objectSet></specSet><options/>' % (typ, ''.join('<pathSet>%s</pathSet>' % p for p in paths), typ, escape(mo))
        o = {}
        for r in vc.call('RetrievePropertiesEx', vc.sc['propertyCollector'], q):
            for z in r.findall('objects'):
                for p in z.findall('propSet'): o[p.findtext('name')] = p.find('val')
        return o


def names(vc, refs):
    by, out = {}, {}
    for e in refs: by.setdefault(e.get('type') or 'Network', []).append(e.text)
    for t, mos in by.items():
        try:
            for m, d in vc.objprops(t, mos, ['name']).items(): out[m] = d.get('name') or m
        except Exception: pass
    return out


def tx(e, p, d=''):
    if e is None: return d
    v = e.findtext(p)
    return d if v is None else v


def ago(iso):
    try:
        t = time.mktime(time.strptime(iso[:19], '%Y-%m-%dT%H:%M:%S')) - time.timezone
        d = (time.time() - t) / 86400
        return '%d days' % d if d >= 1 else '%d hours' % (d * 24)
    except Exception: return ''


# ── 1. 구성
CFG = ['config.guestFullName', 'guest.guestFullName', 'guest.toolsRunningStatus', 'guest.toolsVersionStatus2', 'config.version', 'config.hardware.numCPU', 'config.hardware.numCoresPerSocket', 'config.hardware.memoryMB',
       'config.cpuAllocation', 'config.memoryAllocation', 'config.latencySensitivity', 'config.cpuHotAddEnabled', 'config.memoryHotAddEnabled', 'runtime.bootTime', 'runtime.consolidationNeeded', 'runtime.powerState',
       'snapshot', 'datastore', 'summary.storage.committed', 'summary.storage.uncommitted', 'config.extraConfig', 'resourceConfig', 'guest.hostName', 'runtime.connectionState']


def snaps(e):
    out = []
    def walk(n, d):
        for s in n.findall('rootSnapshotList') + n.findall('childSnapshotList'):
            out.append((s.findtext('name'), (s.findtext('createTime') or '')[:19], d)); walk(s, d + 1)
    if e is not None: walk(e, 0)
    return out


def alloc(e):
    if e is None: return '', '', ''
    r, l = tx(e, 'reservation', '0'), tx(e, 'limit', '-1')
    return r, l, tx(e, 'shares/level')


def cfg_vc(f, x):
    vc = f.vcs[x['vc']]; p = vc_el(vc, 'VirtualMachine', x['mo'], CFG); g = lambda k: (p[k].text or '') if p.get(k) is not None else ''
    ex = {tx(o, 'key'): tx(o, 'value') for o in (p['config.extraConfig'] if p.get('config.extraConfig') is not None else [])}
    ds = names(vc, list(p['datastore'])) if p.get('datastore') is not None else {}
    cr, cl, cs = alloc(p.get('config.cpuAllocation')); mr, ml, ms = alloc(p.get('config.memoryAllocation'))
    sn = snaps(p.get('snapshot'))
    return dict(os=g('config.guestFullName') or g('guest.guestFullName'), tools=g('guest.toolsRunningStatus'), toolsv=g('guest.toolsVersionStatus2'), hw=g('config.version'), vcpu=int(g('config.hardware.numCPU') or 0),
                cps=int(g('config.hardware.numCoresPerSocket') or 0), mem=int(g('config.hardware.memoryMB') or 0), cres=cr, clim=cl, csh=cs, mres=mr, mlim=ml, msh=ms,
                lat=tx(p.get('config.latencySensitivity'), 'level'), chot=g('config.cpuHotAddEnabled') == 'true', mhot=g('config.memoryHotAddEnabled') == 'true', boot=g('runtime.bootTime'),
                cons=g('runtime.consolidationNeeded') == 'true', power=g('runtime.powerState'), snaps=sn, ds=', '.join(sorted(ds.values())), used=float(g('summary.storage.committed') or 0), host=g('guest.hostName'),
                ex={k: v for k, v in ex.items() if not re.search(r'(cookie|derivedName|phys_bits_used|swap\.|^numa\.autosize)', k) and not (k == 'sched.cpu.latencySensitivity' and v == 'normal') and re.match(r'(numa\.|sched\.|cpuid\.coresPerSocket|vcpu\.hotadd|mem\.hotadd|monitor\.|ethernet\d+\.(coalescingScheme|ctxPerDev|pnicFeatures|udpRSS))', k)}, src='vCenter')


def vmx_path(sh, name):
    o = sh.run('localcli vm process list', timeout=30); cur, path, wid = '', '', ''
    for l in o.splitlines():
        if l and not l.startswith(' '): cur = l.rstrip(':').strip()
        m = re.search(r'Config File:\s*(.+)', l)
        if m and cur == name: path = m.group(1).strip()
        m = re.search(r'World ID:\s*(\d+)', l)
        if m and cur == name: wid = m.group(1)
    return path, wid


def cfg_host(f, x):
    h, sh = need_host(f, x, 'the VM configuration')
    path, _ = vmx_path(sh, x['name'])
    if not path: raise RuntimeError('VM %s is not running on host %s, so its configuration file cannot be found without vCenter' % (x['name'], h['name']))
    t = sh.run("grep -E '^(guestOS|virtualHW\\.version|numvcpus|cpuid\\.coresPerSocket|memSize|sched\\.|numa\\.|vcpu\\.hotadd|mem\\.hotadd|tools\\.|monitor\\.|ethernet[0-9]+\\.(present|virtualDev|networkName|address|generatedAddress|startConnected|coalescingScheme|ctxPerDev|pnicFeatures|udpRSS)|(scsi|sata|nvme)[0-9]+:[0-9]+\\.(fileName|present))' %s" % shlex.quote(path), timeout=30)
    ex = dict((a.strip(), b.strip().strip('"')) for a, _, b in (l.partition('=') for l in t.splitlines()) if b)
    g = lambda k, d='': ex.get(k, d)
    return dict(os=g('guestOS'), tools='', toolsv='', hw='vmx-' + g('virtualHW.version'), vcpu=int(g('numvcpus', '1') or 1), cps=int(g('cpuid.coresPerSocket', '0') or 0), mem=int(g('memSize', '0') or 0),
                cres=g('sched.cpu.min', '0'), clim=g('sched.cpu.max', '-1'), csh=g('sched.cpu.shares', 'normal'), mres=g('sched.mem.min', '0'), mlim=g('sched.mem.max', '-1'), msh=g('sched.mem.shares', 'normal'),
                lat=g('sched.cpu.latencySensitivity', 'normal'), chot=g('vcpu.hotadd') == 'TRUE', mhot=g('mem.hotadd') == 'TRUE', boot='', cons=False, power='poweredOn', snaps=[], ds=path.split(']')[0].strip('['), used=0, host='',
                ex={k: v for k, v in ex.items() if re.match(r'(numa\.|sched\.(cpu|mem)\.(affinity|latency|htsharing)|monitor\.|ethernet\d+\.(coalescingScheme|ctxPerDev|pnicFeatures|udpRSS))', k)}, src='host %s (configuration file %s)' % (h['name'], path))


def config(f, x):
    c = cfg_vc(f, x) if x.get('mo') and x.get('vc') in f.vcs else cfg_host(f, x)
    h = host_of(f, x) or {}; F = []
    unl = lambda v: v in ('', '-1', None)
    rows = [['Guest OS', c['os'] or 'Unknown'], ['Power', {'poweredOn': 'On', 'poweredOff': 'Off', 'suspended': 'Suspended'}.get(c['power'], c['power'])], ['Host', h.get('name', '')], ['Cluster', h.get('cluster', '')], ['Datastores', c['ds']]]
    if c['src'] == 'vCenter':
        tl = c['tools']
        rows.append(['VMware Tools', V('ok' if tl == 'guestToolsRunning' else 'warn', {'guestToolsRunning': 'Running', 'guestToolsNotRunning': 'Not running', 'guestToolsExecutingScripts': 'Starting'}.get(tl, tl or 'Unknown'))])
        if c['toolsv']: rows.append(['VMware Tools version', {'guestToolsUnmanaged': 'open-vm-tools, updated by the guest OS', 'guestToolsCurrent': 'Current', 'guestToolsNeedUpgrade': 'upgrade available', 'guestToolsTooOld': 'too old', 'guestToolsNotInstalled': 'not installed', 'guestToolsSupportedOld': 'old but supported'}.get(c['toolsv'], c['toolsv'])])
        if tl != 'guestToolsRunning' and c['power'] == 'poweredOn': F.append('VMware Tools is not running: guest IP, heartbeat and graceful shutdown do not work, and vmxnet3 drivers may be old')
        if c['boot']: rows.append(['Powered on since', '%s UTC (%s)' % (c['boot'][:19].replace('T', ' '), ago(c['boot']))])
        rows.append(['Disk space used', '%.1f GB' % (c['used'] / 2 ** 30)])
    rows += [['Virtual hardware', c['hw']], ['vCPUs', c['vcpu']], ['Cores per socket', c['cps'] or 'Not set'], ['Memory', '%.1f GB' % (c['mem'] / 1024)]]
    rows.append(['CPU reservation · limit · shares', '%s MHz · %s · %s' % (c['cres'], 'None' if unl(c['clim']) else c['clim'] + ' MHz', c['csh'])])
    rows.append(['Memory reservation · limit · shares', '%s MB · %s · %s' % (c['mres'], 'None' if unl(c['mlim']) else c['mlim'] + ' MB', c['msh'])])
    if not unl(c['clim']): F.append('A CPU limit of %s MHz is set. When the VM needs more, it waits (Max limited) even if the host is idle' % c['clim'])
    if not unl(c['mlim']) and c['mlim'] != str(c['mem']): F.append('A memory limit of %s MB is set below the configured %d MB. The host balloons or swaps the VM above the limit' % (c['mlim'], c['mem']))
    rows.append(['Latency sensitivity', c['lat'] or 'normal'])
    rows.append(['CPU hot add · memory hot add', '%s · %s' % ('On' if c['chot'] else 'Off', 'On' if c['mhot'] else 'Off')])
    if c['chot'] and c['vcpu'] > 8: F.append('CPU hot add is on. ESX then hides the NUMA layout (vNUMA) from the guest, so a large VM cannot place memory well')
    if c['cons']: F.append('Disk consolidation is needed: a snapshot delete left delta disks')
    sec = [{'title': 'Configuration', 'cols': ['Item', 'Value'], 'rows': rows, 'num': [], 'note': 'Read from %s. Nothing is changed.' % c['src']}]
    if c['snaps']:
        old = [s for s in c['snaps'] if ago(s[1]).endswith('days') and int(ago(s[1]).split()[0]) >= 3]
        if old: F.append('%d snapshots, the oldest is %s old. Snapshots slow disk writes and grow without limit' % (len(c['snaps']), ago(min(s[1] for s in c['snaps']))))
        sec.append({'title': 'Snapshots', 'cols': ['Snapshot', 'Created (UTC)', 'Age'], 'rows': [['  ' * d + n, t.replace('T', ' '), ago(t)] for n, t, d in c['snaps']], 'num': [], 'note': ''})
    if c['ex']: sec.append({'title': 'Advanced settings that change scheduling, NUMA or networking', 'cols': ['Setting', 'Value'], 'rows': sorted([k, v] for k, v in c['ex'].items()), 'num': [], 'note': 'Settings like numa.* or sched.cpu.affinity override the ESX scheduler. Remove them unless a vendor requires them.'})
    return {'sections': sec, 'find': [('warn', z) for z in F]}


# ── 2. 최근 5분 성능
PC = ['cpu.usage.average', 'cpu.ready.summation', 'cpu.costop.summation', 'cpu.swapwait.summation', 'cpu.maxlimited.summation', 'mem.usage.average', 'mem.active.average', 'mem.consumed.average', 'mem.vmmemctl.average',
      'mem.swapped.average', 'mem.compressed.average', 'mem.latency.average', 'disk.maxTotalLatency.latest', 'disk.commandsAveraged.average', 'disk.usage.average', 'net.usage.average', 'net.packetsRx.summation',
      'net.packetsTx.summation', 'net.droppedRx.summation', 'net.droppedTx.summation']


def judge(v, warn, bad=None): return 'bad' if bad is not None and v >= bad else 'warn' if v >= warn else 'ok'


def perf_rows(series, n):
    """series: {이름: [값…]} 20초 간격. 행: 지표, 지금, 5분 평균, 5분 최대, 정상 기준, 결과"""
    pct = lambda ms: ms / 20000 * 100
    D = [('CPU used %', 'cpu.usage.average', lambda v: v / 100, 'Below 90', (90, None)),
         ('CPU ready per vCPU %', 'cpu.ready.summation', lambda v: pct(v) / n, 'Below 5', (5, 10)),
         ('Co-stop per vCPU %', 'cpu.costop.summation', lambda v: pct(v) / n, 'Below 3', (3, None)),
         ('Waiting for swap-in per vCPU %', 'cpu.swapwait.summation', lambda v: pct(v) / n, '0', (1, 5)),
         ('Held back by CPU limit per vCPU %', 'cpu.maxlimited.summation', lambda v: pct(v) / n, '0', (1, None)),
         ('Memory used (active) %', 'mem.usage.average', lambda v: v / 100, '', None),
         ('Memory active GB', 'mem.active.average', lambda v: v / 1048576, '', None),
         ('Memory consumed GB', 'mem.consumed.average', lambda v: v / 1048576, '', None),
         ('Ballooned GB', 'mem.vmmemctl.average', lambda v: v / 1048576, '0', (0.01, None)),
         ('Swapped GB', 'mem.swapped.average', lambda v: v / 1048576, '0', (0.01, 1)),
         ('Compressed GB', 'mem.compressed.average', lambda v: v / 1048576, '0', (0.01, None)),
         ('Memory latency %', 'mem.latency.average', lambda v: v, 'Below 1', (1, 5)),
         ('Disk latency (highest) ms', 'disk.maxTotalLatency.latest', lambda v: v, 'Below 20', (20, 50)),
         ('Disk IOPS', 'disk.commandsAveraged.average', lambda v: v, '', None),
         ('Disk MB/s', 'disk.usage.average', lambda v: v / 1024, '', None),
         ('Network Mbps', 'net.usage.average', lambda v: v * 8 / 1000, '', None),
         ('Packets received/s', 'net.packetsRx.summation', lambda v: v / 20, '', None),
         ('Packets sent/s', 'net.packetsTx.summation', lambda v: v / 20, '', None),
         ('Received packets dropped/s', 'net.droppedRx.summation', lambda v: v / 20, '0', (0.01, 10)),
         ('Sent packets dropped/s', 'net.droppedTx.summation', lambda v: v / 20, '0', (0.01, 10))]
    rows, F = [], []
    for lab, k, cv, norm, th in D:
        s = [cv(z) for z in series.get(k) or [] if z >= 0]
        if not s: continue
        now, av, mx = s[-1], sum(s) / len(s), max(s)
        st = V(judge(mx, *th), {'ok': 'Normal', 'warn': 'Warning', 'bad': 'Critical'}[judge(mx, *th)]) if th else ''
        rows.append([lab, round(now, 2), round(av, 2), round(mx, 2), norm, st])
        if th and judge(mx, *th) != 'ok': F.append((judge(mx, *th), '%s reached %.2f in the last 5 minutes (normal: %s)' % (lab, mx, norm)))
    return rows, F


HINT = {'CPU ready per vCPU %': 'The VM waits for a physical core: the host is busy or the VM has more vCPUs than it uses. Check host CPU and the vCPU count.',
        'Co-stop per vCPU %': 'vCPUs of this VM wait for each other: usually too many vCPUs. Reduce vCPUs to what the application uses.',
        'Waiting for swap-in per vCPU %': 'The VM waits for memory pages to come back from swap: host memory is short.',
        'Held back by CPU limit per vCPU %': 'A CPU limit on the VM or its resource pool stops it. Remove or raise the limit.',
        'Ballooned GB': 'The host reclaimed memory from the guest: host memory is short or a memory limit is set.',
        'Swapped GB': 'Part of the VM memory is on disk. Even after memory is free again, it returns only when used.',
        'Disk latency (highest) ms': 'Storage answers slowly. Compare with the datastore and other VMs on the same datastore.',
        'Received packets dropped/s': 'The guest does not empty its receive ring fast enough. Check guest CPU and the vmxnet3 ring size (vNIC Port details).'}


def esxtop_once(sh):
    from esxtop import REMOTE, shape
    o = sh.run('esxtop -b -d 2 -n 2 2>/dev/null | python3 -u -c ' + shlex.quote(REMOTE), timeout=40)
    L = [l for l in o.splitlines() if l.startswith('{')]
    if not L: raise RuntimeError('esxtop returned no values')
    return shape(json.loads(L[-1]))


def perf(f, x):
    if x.get('on') is False: raise RuntimeError('The VM is powered off, so it has no performance values')
    n = x.get('vcpu') or 1
    if x.get('mo') and x.get('vc') in f.vcs:
        p = f.vcs[x['vc']].perf('VirtualMachine', [x['mo']], PC, 15).get(x['mo'])
        if not p or not any(k != '_t' and v for k, v in p.items()): raise RuntimeError('vCenter has no real-time values for this VM yet (just powered on or moved). Try again in a minute')
        rows, F = perf_rows(p, n); t = p.get('_t') or []
        F2 = [(s, m + '. ' + HINT.get(m.split(' reached')[0], '')) for s, m in F]
        return {'sections': [{'title': 'Last 5 minutes (vCenter real-time, every 20 seconds)', 'cols': ['Metric', 'Now', 'Average', 'Highest', 'Normal range', 'Result'], 'rows': rows, 'num': [1, 2, 3],
                              'note': ('%d samples, %s to %s. Read from vCenter. Nothing is read from the host.' % (len(t), t[0][11:19], t[-1][11:19])) if t else 'Read from vCenter. Nothing is read from the host.'}], 'find': F2}
    h, sh = need_host(f, x, 'live VM values')
    d = esxtop_once(sh); v = next((z for z in d['vm'] if z['name'] == x['name']), None)
    if not v: raise RuntimeError('esxtop on %s does not list VM %s. It may be off or on another host' % (h['name'], x['name']))
    k1 = max(1, v['vcpu']); F = []
    rows = [['CPU used %', round(v['used'], 1), 'Below %d (100 per vCPU)' % (90 * k1)], ['CPU ready per vCPU %', v['rdy1'], 'Below 5'], ['CPU ready, highest vCPU %', v['rdymax'], 'Below 10'], ['Co-stop per vCPU %', round(v['cstp'] / k1, 2), 'Below 3'],
            ['Waiting for swap-in per vCPU %', round(v['swpwt'] / k1, 2), '0'], ['Held back by CPU limit per vCPU %', round(v['mlmtd'] / k1, 2), '0'], ['Memory size GB', round(v['mem'] / 1024, 1), ''], ['Memory consumed GB', round(v['cons'] / 1024, 1), ''], ['Memory touched (active) GB', round(v['touch'] / 1024, 1), ''],
            ['Ballooned GB', round(v['balloon'] / 1024, 2), '0'], ['Swapped GB', round(v['swap'] / 1024, 2), '0'], ['Compressed GB', round(v['zip'] / 1024, 2), '0']]
    def mark(r):
        lab, val = r[0], r[1]; th = {'CPU ready per vCPU %': (5, 10), 'CPU ready, highest vCPU %': (10, 20), 'Co-stop per vCPU %': (3, None), 'Waiting for swap-in per vCPU %': (1, 5), 'Held back by CPU limit per vCPU %': (1, None), 'Ballooned GB': (0.01, None), 'Swapped GB': (0.01, 1), 'Compressed GB': (0.01, None)}.get(lab)
        if not th: return r + ['']
        s = judge(val, *th)
        if s != 'ok': F.append((s, '%s is %s (normal: %s). %s' % (lab, val, r[2], HINT.get(lab, ''))))
        return r + [V(s, {'ok': 'Normal', 'warn': 'Warning', 'bad': 'Critical'}[s])]
    rows = [mark(r) for r in rows]
    vc = [[z['vcpu'], z['used'], z['rdy'], z['cstp'], z['mlmtd'], z['swpwt']] for z in v['vcpus']]
    pre = x['name']
    nets = [[z['name'], z['rxm'], z['txm'], z['rxpps'], z['txpps'], V('warn' if z['rxd'] > 0 else 'ok', z['rxd']), V('warn' if z['txd'] > 0 else 'ok', z['txd'])] for z in d['net'] if z['name'].startswith(pre + '.') or z['name'] == pre]
    dk = [[z['name'], z['rd'], z['wr'], z['rmb'], z['wmb'], V(judge(max(z['latr'], z['latw']), 20, 50), z['latr']), V(judge(max(z['latr'], z['latw']), 20, 50), z['latw'])] for z in d['vdisk'] if z['name'].startswith(pre + ':')]
    S = [{'title': 'Now (esxtop on host %s, 2-second sample)' % h['name'], 'cols': ['Metric', 'Now', 'Normal range', 'Result'], 'rows': rows, 'num': [1], 'note': 'vCenter is not registered, so values come from esxtop on the host. One sample, then esxtop ends.'},
         {'title': 'Per vCPU', 'cols': ['vCPU', 'Used %', 'Ready %', 'Co-stop %', 'Held back by limit %', 'Swap wait %'], 'rows': vc, 'num': [1, 2, 3, 4, 5], 'note': 'One vCPU with high ready while others are idle means the guest pins work to that vCPU.'}]
    if nets: S.append({'title': 'vNIC ports', 'cols': ['Port', 'Rx Mbps', 'Tx Mbps', 'Rx packets/s', 'Tx packets/s', 'Rx dropped %', 'Tx dropped %'], 'rows': nets, 'num': [1, 2, 3, 4, 5, 6], 'note': ''})
    if dk: S.append({'title': 'Virtual disks', 'cols': ['Disk', 'Reads/s', 'Writes/s', 'Read MB/s', 'Write MB/s', 'Read latency ms', 'Write latency ms'], 'rows': dk, 'num': [1, 2, 3, 4, 5, 6], 'note': ''})
    return {'sections': S, 'find': F}


# ── 3. NUMA
def numa(f, x):
    import numa as N
    h, sh = need_host(f, x, 'NUMA placement')
    p = N.host_parse(sh.run(N.CMD, timeout=60))
    v = next((z for z in p['vms'] if z['name'] == x['name']), None)
    S = [{'title': 'Host %s' % h['name'], 'cols': ['NUMA nodes', 'CPU packages', 'Cores', 'Cores per node', 'Memory per node GB'], 'rows': [[p['n'], p['pk'], p['co'], p['co'] // max(1, p['n']), round(sum(z['total'] for z in p['nodes']) / max(1, len(p['nodes'])) / 1048576, 1) if p['nodes'] else '']], 'num': [0, 1, 2, 3, 4], 'note': ''}]
    F = []
    if p['n'] <= 1: S[0]['note'] = 'The host has one NUMA node, so all memory of the VM is local.'; return {'sections': S, 'find': []}
    if not v: raise RuntimeError('The NUMA scheduler on %s does not list VM %s. It may be powered off' % (h['name'], x['name']))
    t = v['loc'] + v['rem']; pc = round(100 * v['loc'] / t, 1) if t else 100.0; cpn = p['co'] // max(1, p['n']); n = x.get('vcpu') or v['w']
    nd = ', '.join('node %d: %.0f%%' % z for z in sorted(v['nodes'].items()) if z[1] >= 1)
    rows = [['Home node', ', '.join(map(str, sorted(set(v['home']))))], ['NUMA clients', len(v['home'])], ['vCPUs', n], ['Local memory now', V('bad' if pc < 50 else 'warn' if pc < 80 else 'ok', '%s%%' % pc)], ['Remote memory', '%.1f GB' % (v['rem'] / 1048576)],
            ['Local since power-on', ('%d%%' % (sum(v['cum']) / len(v['cum']))) if v['cum'] else ''], ['CPU time per node', nd], ['Locality moves (since power-on)', v['lmig']], ['All NUMA moves (since power-on)', v['mig']]]
    if t > 262144 and pc < 80: F.append(('warn', '%.0f%% of the memory of this VM is on another NUMA node. Memory access is slower. Causes: the VM is larger than one node, the home node is busy, or memory was allocated before a move' % (100 - pc)))
    if n > cpn: F.append(('info', '%d vCPUs are more than the %d cores of one node, so ESX splits the VM into %d NUMA clients. The guest should see the same layout (vNUMA)' % (n, cpn, len(v['home']))))
    if len(v['home']) == 1 and len([1 for z in v['nodes'].values() if z >= 20]) > 1: F.append(('warn', 'The VM runs on several nodes although it has one home node: the home node is overloaded'))
    S.append({'title': 'This VM', 'cols': ['Item', 'Value'], 'rows': rows, 'num': [], 'note': 'Read with sched-stats on the host (read only).'})
    try:
        path, _ = vmx_path(sh, x['name'])
        if path:
            d = path.rsplit('/', 1)[0]; lg = sh.run("grep -h 'numaHost:' %s/vmware.log %s/vmware-*.log 2>/dev/null | tail -n 6" % (shlex.quote(d), shlex.quote(d)), timeout=20)
            if lg.strip(): S.append({'title': 'vNUMA layout at the last power-on (vmware.log)', 'cols': ['Line'], 'rows': [[re.sub(r'^.*?numaHost:\s*', '', l)] for l in lg.splitlines()], 'num': [], 'note': 'VPDs are virtual NUMA nodes the guest sees, PPDs are physical placements. Equal counts mean the guest layout matches the host.'})
    except Exception: pass
    return {'sections': S, 'find': F}


# ── 4. vNIC · DFW
def vnics(f, x):
    rows, F = [], []
    ch = [c for c in x.get('children', []) if c['kind'] == 'vnic']
    vcrows = {}
    if x.get('mo') and x.get('vc') in f.vcs:
        vc = f.vcs[x['vc']]; p = vc_el(vc, 'VirtualMachine', x['mo'], ['config.hardware.device', 'guest.net', 'network'])
        net = names(vc, list(p['network'])) if p.get('network') is not None else {}
        ips = {}
        for g in (p['guest.net'] if p.get('guest.net') is not None else []): ips[(g.findtext('macAddress') or '').lower()] = (', '.join(i.text for i in g.findall('ipAddress')), g.findtext('network') or '', g.findtext('connected'))
        for d in (p['config.hardware.device'] if p.get('config.hardware.device') is not None else []):
            mac = d.findtext('macAddress')
            if not mac: continue
            t = (d.get(XT) or '').replace('Virtual', ''); b = d.find('backing'); nw = ''
            if b is not None:
                nw = b.findtext('deviceName') or ''
                if not nw and b.find('port') is not None: k_ = b.findtext('port/portgroupKey') or ''; nw = net.get(k_, k_)      # 포트그룹 ID 대신 이름
                if not nw and b.findtext('opaqueNetworkId'): nw = 'NSX segment ' + b.findtext('opaqueNetworkId')
            ip, gn, _ = ips.get(mac.lower(), ('', '', ''))
            vcrows[mac.lower()] = [d.findtext('deviceInfo/label') or '', mac, gn or nw, t, V('ok' if d.findtext('connectable/connected') == 'true' else 'bad', 'Connected' if d.findtext('connectable/connected') == 'true' else 'Not connected'), 'Yes' if d.findtext('connectable/startConnected') == 'true' else 'No', ip]
            if d.findtext('connectable/connected') != 'true' and x.get('on') is not False: F.append(('bad', '%s is not connected, so the VM has no traffic on it' % (d.findtext('deviceInfo/label') or mac)))
            if t.lower() in ('e1000', 'e1000e'): F.append(('warn', '%s uses %s. vmxnet3 has more receive queues and fewer drops' % (d.findtext('deviceInfo/label') or mac, t)))
    dfw = {}
    h = host_of(f, x)
    if ch and h and f.can('host', h['ip']):
        sh = f.ssh('host', h['ip'])
        for c in ch:
            if not c.get('filter'): continue
            o = sh.run('vsipioctl getrules -f %s | grep -c "rule "; vsipioctl getconncount -f %s' % (c['filter'], c['filter']), timeout=30).split()
            dfw[(c.get('mac') or '').lower()] = (c['filter'], o[0] if o else '', o[-1] if len(o) > 1 else '')
    keys = list(vcrows) or [(c.get('mac') or '').lower() for c in ch]
    for k in keys:
        c = next((z for z in ch if (z.get('mac') or '').lower() == k), {})
        r = vcrows.get(k) or [c.get('name', ''), c.get('mac', ''), c.get('portset', ''), '', '', '', '']
        fl, nr, cc = dfw.get(k, (c.get('filter', ''), '', ''))
        r = r + [fl or ('None' if c else ''), nr, cc]
        rows.append(r)
    note = ('DFW rule and connection counts need an ESX root login to the host.' if ch and not dfw else 'DFW columns: rules applied to this vNIC and connections in its table, read with vsipioctl on the host.') if vcrows else ('DFW rule and connection counts need an ESX root login to the host. Network names and IP addresses need vCenter.' if ch and not dfw else 'DFW columns are read with vsipioctl on the host. Network names and IP addresses need vCenter.')
    return {'sections': [{'title': 'vNICs', 'cols': ['vNIC', 'MAC', 'Network', 'Type', 'State', 'Connect at power-on', 'Guest IP', 'DFW filter', 'DFW rules', 'Connections'], 'rows': rows, 'num': [8, 9], 'note': note}], 'find': F}


# ── 5. 이벤트
def events(f, x):
    if not (x.get('mo') and x.get('vc') in f.vcs): raise RuntimeError('Events come from vCenter, and vCenter is not registered. Register vCenter in Administration > Integrations')
    vc = f.vcs[x['vc']]; z = lambda t: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t)); b = time.time(); a = b - 7 * 86400
    r = vc.call('QueryEvents', ('EventManager', 'EventManager'), '<filter><entity><entity type="VirtualMachine">%s</entity><recursion>self</recursion></entity><time><beginTime>%s</beginTime><endTime>%s</endTime></time></filter>' % (x['mo'], z(a), z(b)))
    rows, F = [], []
    for e in r:
        k = e.get(XT) or ''; m = e.findtext('fullFormattedMessage') or ''
        if not m or k in ('UserLoginSessionEvent', 'UserLogoutSessionEvent'): continue
        s = 'bad' if re.search(r'(Failover|Failed|failed|Error|error|lost|Lost|HA)', k + m) else 'warn' if re.search(r'(Migrat|Relocat|Reconfig|PoweredOff|Reset|Snapshot)', k + m) else 'ok'
        rows.append([(e.findtext('createdTime') or '')[:19].replace('T', ' '), V(s, {'ok': 'Info', 'warn': 'Change', 'bad': 'Error'}[s]), e.findtext('userName') or '', m])
    rows.sort(key=lambda r: r[0], reverse=True)
    mig = sum(1 for r in rows if re.search(r'migrat', r[3], re.I))
    if mig >= 10: F.append(('warn', '%d migrations in 7 days. Frequent vMotion means DRS keeps rebalancing this VM' % mig))
    return {'sections': [{'title': 'Events of the last 7 days (newest first)', 'cols': ['Time (UTC)', 'Type', 'User', 'Event'], 'rows': rows[:500], 'num': [], 'note': 'vMotion, power, reconfiguration, snapshots, HA and alarms of this VM, from vCenter.' + (' Showing 500 of %d.' % len(rows) if len(rows) > 500 else '')}], 'find': F}


# ── 6. vmware.log
def vmlog(f, x):
    h, sh = need_host(f, x, 'vmware.log')
    path, _ = vmx_path(sh, x['name'])
    if not path: raise RuntimeError('VM %s is not running on host %s, so vmware.log cannot be found' % (x['name'], h['name']))
    d = path.rsplit('/', 1)[0]
    return R(sh.run('tail -n 400 %s/vmware.log' % shlex.quote(d), timeout=30)[-120000:], 'Last 400 lines of %s/vmware.log on host %s. Look for vMotion, snapshot, device and guest errors' % (d, h['name']))


VIEWS = [('cfg', 'Configuration', config), ('perf', 'Performance', perf), ('numa', 'NUMA', numa), ('nic', 'vNICs and DFW', vnics), ('ev', 'Events', events), ('log', 'vmware.log', vmlog)]
