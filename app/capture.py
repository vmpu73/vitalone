"""여러 지점 동시 캡처. pcap은 SSH로 흘려 받아 장비에 파일을 남기지 않는다."""
import json, os, re, secrets, shlex, shutil, subprocess, tempfile, threading, time
import analyzer, ff
MAXP, MAXS, MAXB = ff.L['points'], 300, 100 << 20
EXPR = re.compile(r'^[A-Za-z0-9 .:/()!=<>&|\[\]-]*$')
_edge_lock = threading.Lock()


def check_expr(e):
    e = ' '.join((e or '').split())
    if len(e) > 1500 or not EXPR.match(e) or e.startswith('-'): raise ValueError('The filter contains characters that are not allowed')
    if e:
        e = re.sub(r'(?<![\w.])(?<!host )(?<!net )(?<!src )(?<!dst )(\d+\.\d+\.\d+\.\d+)(/\d+)?', lambda m: ('net ' if m.group(2) else 'host ') + m.group(0), e)
        if not shutil.which('tcpdump'): raise ValueError('The filter validator (tcpdump) is missing')
        with tempfile.NamedTemporaryFile() as t:       # 빈 pcap에 필터를 걸어 문법만 본다(권한이 필요 없음)
            t.write(b'\xd4\xc3\xb2\xa1\x02\x00\x04\x00' + bytes(8) + b'\x00\x00\x04\x00\x01\x00\x00\x00'); t.flush()
            r = subprocess.run(['tcpdump', '-r', t.name, e], capture_output=True, timeout=8)
        if r.returncode: raise ValueError('Filter syntax error: ' + r.stderr.decode(errors='replace').strip()[-200:])
    return e


class Captures:
    def __init__(self, store, fab, jobs=None):
        self.store, self.fab, self.run, self.jobs = store, fab, {}, jobs
        self.dir = os.path.join(store.root, 'captures'); os.makedirs(self.dir, exist_ok=True)
        for c in store.q("select * from cap where state='running'"):      # 비정상 종료 흔적
            store.q("update cap set state='interrupted' where id=?", c['id'])

    def cleanup_stale(self):
        """앱이 죽어 남은 span만 정리. 우리가 기록한 LIF와 같을 때만 지운다."""
        done = []
        for s in self.store.q('select * from span'):
            if any(p.get('edge') == s['edge'] and p.get('sid') == s['sid'] for d in self.run.values() for p in d['points']): continue
            try: self._close(s['edge'], s['sid'], s['lif']); done.append(s)
            except Exception: pass
        return done

    def start(self, who, ids, expr, secs, snap=256):
        fab = self.fab(); secs = int(secs); snap = int(snap)
        if snap not in (256, 1600, 65535): raise ValueError('Invalid snap length')
        per = [(i, None) if isinstance(i, str) else (str(i['id']), i.get('expr')) for i in ids]
        if not 1 <= len(per) <= MAXP: raise ValueError('Select 1 to %d capture points' % MAXP)
        if not 1 <= secs <= MAXS: raise ValueError('The capture duration must be 1 to %d seconds' % MAXS)
        if len(self.run) >= ff.L['caps']: raise ValueError('This size (%s) allows %d concurrent captures' % (ff.L['name'], ff.L['caps']))
        if shutil.disk_usage(self.dir).free < len(per) * MAXB + (1 << 30): raise ValueError('Not enough storage space')
        self.prune(); expr = check_expr(expr); pts = []
        for i, pe in per:
            base, _, stage = i.partition('#'); x = fab.idx.get(base)
            if not x or x['kind'] not in ('lif', 'pport', 'vmnic', 'vmk', 'vnic'): raise ValueError('This object cannot be captured')
            if x['kind'] == 'vnic' and stage in ('pre', 'post') and not x.get('filter'): raise ValueError('%s has no DFW filter' % x.get('vm'))
            if x['kind'] in ('lif', 'pport') and int(x['ver'].split('.')[0]) >= 9: raise ValueError('Capture on NSX %s Edge is not verified with this method (tcpdump crashes on 9.1.1)' % x['ver'])
            nm = {'lif': '%s / %s / %s' % (x.get('edge_name'), x.get('router'), x['name']), 'pport': '%s / %s' % (next((e['name'] for e in fab.tree_.get('edges', []) if e.get('ip') == x.get('edge')), x.get('edge')), x['name']), 'vnic': '%s.%s' % (x.get('vm'), x['name'])}.get(x['kind'], '%s / %s' % (x.get('host_name'), x['name']))
            if x['kind'] == 'vnic': nm += {'pre': ' (before DFW)', 'post': ' (after DFW)'}.get(stage, ' (switch port)')
            warn = '%s on this Edge is Standby. There may be no traffic' % x['router'] if x['kind'] == 'lif' and x['ha'] == 'Standby' else ''
            pts.append({'id': i, 'name': nm, 'expr': check_expr(pe) if pe else expr, 'state': 'starting', 'bytes': 0, 'pkts': 0, 'warn': warn, 'edge': x.get('edge'), 'dev': x.get('edge') or x.get('host'), 'base': base, 'stage': stage, '_x': x, '_stage': stage})
        for ip in {p['edge'] for p in pts if p['edge']}:
            if len([p for p in pts if p['edge'] == ip]) > 5: raise ValueError('One Edge supports up to 5 concurrent capture points (%s)' % ip)
        cid = time.strftime('%Y%m%d-%H%M%S-') + secrets.token_hex(3)
        os.makedirs(os.path.join(self.dir, cid)); d = {'id': cid, 't': time.time(), 'who': who, 'expr': expr, 'secs': secs, 'snap': snap, 'state': 'running', 'points': pts, 'stop': False}
        self.run[cid] = d; self._save(d); self.store.audit(who, 'capture.start', id=cid, points=[p['name'] for p in pts], expr=expr, secs=secs)
        threading.Thread(target=self._all, args=(d, fab), daemon=True).start()
        return cid

    def add_file(self, who, name, src):
        cid = time.strftime('%Y%m%d-%H%M%S-') + secrets.token_hex(3); os.makedirs(os.path.join(self.dir, cid)); n = os.path.getsize(src); shutil.move(src, self.path(cid, 0))
        d = {'id': cid, 't': time.time(), 'who': who, 'expr': '', 'secs': 0, 'state': 'done', 'upload': name, 'points': [{'id': '', 'name': name, 'expr': '', 'state': 'done', 'bytes': n, 'pkts': 0, 'warn': '', 'edge': None, 'dev': None, 'base': ''}], 'stop': False}
        self._save(d); self.store.audit(who, 'capture.upload', id=cid, name=name); return cid

    def size(self, cid):
        p = os.path.join(self.dir, cid)
        return sum(e.stat().st_size for e in os.scandir(p)) if os.path.isdir(p) else 0

    def delete(self, ids, who):
        """끝난 캡처의 파일과 기록을 지운다. 실행 중인 것은 건드리지 않는다."""
        n = 0
        for cid in ids:
            if cid in self.run or not re.fullmatch(r'[0-9a-f-]{1,40}', cid) or not self.store.q('select id from cap where id=?', cid): continue
            shutil.rmtree(os.path.join(self.dir, cid), ignore_errors=True); self.store.q('delete from cap where id=?', cid); n += 1
        if n: self.store.audit(who, 'capture.delete', count=n, ids=' '.join(ids[:20]))
        return n

    def prune(self, keep=None, size=8 << 30):
        """오래된 캡처부터 지워 디스크가 차지 않게 한다(보관 건수, 보관 일수, 8 GB)."""
        st = self.store.get('settings') or {}; keep = keep or st.get('keep', 200); old = time.time() - 86400 * st.get('keep_days', 30)
        tot, n = 0, 0
        for i, c in enumerate(self.store.q('select id,t from cap order by t desc')):
            tot += self.size(c['id'])
            if c['id'] not in self.run and (i >= keep or tot > size or c['t'] < old): shutil.rmtree(os.path.join(self.dir, c['id']), ignore_errors=True); self.store.q('delete from cap where id=?', c['id']); n += 1
        if n: self.store.audit('system', 'capture.prune', count=n)
        return n

    def _all(self, d, fab):
        gate = threading.Barrier(len(d['points']))
        ts = [threading.Thread(target=self._one, args=(d, n, p, fab, gate), daemon=True) for n, p in enumerate(d['points'])]
        [t.start() for t in ts]; [t.join() for t in ts]
        st = {p['state'] for p in d['points']}
        d['state'] = 'done' if st <= {'done', 'empty'} else 'failed' if st == {'failed'} else 'partial'
        self._save(d); self.run.pop(d['id'], None); self.store.audit(d['who'], 'capture.end', id=d['id'], state=d['state'])

    def _save(self, d):
        doc = json.dumps(self.public(d), ensure_ascii=False)
        self.store.q('insert or replace into cap values(?,?,?,?,?)', d['id'], d['t'], d['who'], d['state'], doc)

    @staticmethod
    def public(d):
        return dict({k: v for k, v in d.items() if k not in ('points', 'stop')}, points=[{k: v for k, v in p.items() if not k.startswith('_')} for p in d['points']])

    def _open(self, fab, x):
        ip, lif = x['edge'], x['lif']
        with _edge_lock:
            for sid in range(5, 0, -1):                     # 0번은 start capture가 쓰므로 건드리지 않음
                if '[]' not in re.sub(r'\s', '', self._ports(fab, ip, sid)): continue
                self.store.q('insert or replace into span values(?,?,?)', ip, sid, lif)
                try:
                    out = fab.cli(ip, 'set capture session %d interface %s direction dual' % (sid, lif))
                    for _ in range(10):
                        if 'span-%d' % sid in fab.ssh('edgeroot', ip).run('ls /sys/class/net'): return sid
                        time.sleep(.5)
                    raise RuntimeError('Failed to create span: ' + out.strip()[:120])
                except Exception:
                    self._close(ip, sid, lif); raise
        raise RuntimeError('No free capture session')

    @staticmethod
    def _ports(fab, ip, sid):
        m = re.search(r'PORTS\s*:\s*(.*)', fab.cli(ip, 'get capture session %d' % sid)); return m.group(1) if m else '?'

    def _close(self, ip, sid, lif):
        fab = self.fab(); p = self._ports(fab, ip, sid)
        if lif in p:
            fab.cli(ip, 'del capture session %d' % sid)
            if lif in self._ports(fab, ip, sid): raise RuntimeError('Failed to clean up span-%d. Check Edge %s directly' % (sid, ip))
        self.store.q('delete from span where edge=? and sid=?', ip, sid)

    def _one(self, d, n, p, fab, gate):
        x, sid, ch, log, err, own, tag = p['_x'], None, None, '', '', None, None
        path = os.path.join(self.dir, d['id'], '%02d.pcap' % n); secs, e = d['secs'], p['expr']
        try:
            try:
                if x['kind'] in ('lif', 'pport'):
                    sid = self._open(fab, x); p['sid'] = sid; c = own = fab.fresh('edgeroot', x['edge'])      # Edge는 연결 하나당 채널 수가 적어 지점마다 연결을 따로 쓴다
                    cmd = 'exec timeout -k 5 -s INT %d tcpdump -U -nni span-%d -Z root -s %d -w - %s' % (secs, sid, d.get('snap', 256), shlex.quote(e))
                else:
                    c = own = fab.fresh('host', x['host']); st = p['_stage']
                    src = {'vmnic': '--uplink %s --dir 2' % x['name'], 'vmk': '--vmk %s --dir 2' % x['name'], 'vnic': '--dvfilter %s --stage %s' % (x.get('filter'), st) if st in ('pre', 'post') else '--switchport %s --dir 2' % x['port']}[x['kind']]
                    f = '(%s)' % e if e else ''
                    if x['kind'] == 'vmnic' and e: f = '(%s or (udp port 6081 and geneve and %s))' % (f, f)     # 오버레이 안쪽도 검색
                    noself = 'not (host %s and tcp port 22)' % x['host'] if x['kind'] in ('vmnic', 'vmk') else ''
                    f = ' and '.join(filter(None, [noself, f]))
                    cmd = "echo Y | timeout -t %d -s INT pktcap-uw %s -s %d -o - 2>/dev/null | tcpdump-uw -U -r - -w - %s" % (secs, src, d.get('snap', 256), shlex.quote(f))
                c.transport()                                   # 로그인까지 끝낸 뒤 함께 출발해야 시작 시각이 맞는다
            except Exception:
                gate.abort(); raise
            try: gate.wait(45)                                    # 모든 지점이 준비된 뒤 함께 시작
            except threading.BrokenBarrierError: pass
            kind = 'edgeroot' if x['kind'] in ('lif', 'pport') else 'host'
            if self.jobs: tag = self.jobs.begin(x['edge'] if kind == 'edgeroot' else x['host'], kind, 'Packet capture ' + p['name'], secs + 30, d['who']); cmd = self.jobs.wrap(kind, tag, cmd)
            ch = c.channel(); ch.settimeout(2); ch.exec_command(cmd); p['state'] = 'running'; p['began'] = time.time(); end = time.time() + secs + 20
            with open(path, 'wb') as fh:
                while True:
                    try: b = ch.recv(1 << 16)
                    except TimeoutError: b = None
                    while ch.recv_stderr_ready(): log += ch.recv_stderr(4096).decode(errors='replace')
                    if b == b'': break
                    if b: fh.write(b); fh.flush(); p['bytes'] += len(b)
                    if p['bytes'] > MAXB: err = 'Stopped at the size limit (100 MB)'; break
                    if d['stop']: err = 'Stopped by user'; break
                    if time.time() > end: err = 'Timed out while stopping'; break
            while ch.recv_stderr_ready(): log += ch.recv_stderr(4096).decode(errors='replace')
            rc = ch.recv_exit_status() if not err else None
            p['secs'] = round(time.time() - p['began'], 1); p['rc'] = rc
            for _ in analyzer.pcap_packets(path): p['pkts'] += 1
            m = re.search(r'(\d+) packets dropped by kernel', log); p['dropped'] = int(m.group(1)) if m else None
            if p['bytes'] < 24: raise RuntimeError('Capture ended abnormally (no pcap header) ' + log.strip()[-160:])
            if not err and p['secs'] < secs * .8: raise RuntimeError('Ended before the requested %d seconds (%.1f s) %s' % (secs, p['secs'], log.strip()[-160:]))
            p['state'] = 'done' if p['pkts'] else 'empty'; p['note'] = err or ('' if p['pkts'] else '0 packets')
        except Exception as ex:
            p['state'] = 'failed'; p['note'] = str(ex) or type(ex).__name__
        finally:
            if ch:
                ch.close()
            if tag:                                             # 장비에 캡처 프로세스가 남지 않았는지 확인하고, 남았으면 끝낸다
                r = None
                try: r = self.jobs.end(tag, own)
                except Exception as ex: r = {'error': str(ex)}
                if r and r.get('error'): r = self.jobs.end(tag) or r
                p['clean'] = not (r or {}).get('error')
                if not p['clean']: p['note'] = (p.get('note') or '') + ' / Cleanup needs review: %s' % (r or {}).get('error')
            if own: own.close()
            if sid:
                try: self._close(x['edge'], sid, x['lif'])
                except Exception as ex: p['note'] = (p.get('note') or '') + ' / Cleanup needs review: %s' % ex
            self._save(d)

    def get(self, cid):
        if cid in self.run: return self.public(self.run[cid])
        r = self.store.q('select doc,state from cap where id=?', cid)
        return dict(json.loads(r[0]['doc']), state=r[0]['state']) if r else None

    def path(self, cid, n):
        return os.path.join(self.dir, cid, '%02d.pcap' % int(n))

    def compare(self, cid):
        """같은 패킷을 지점별로 맞춘다. 지점마다 시작 · 종료가 조금씩 달라 두 지점이 함께 잡던 시간 안의 패킷만 누락으로 센다."""
        # TSO · LRO 때문에 같은 데이터가 지점마다 다른 크기로 잘리므로 TCP 데이터는 순번 범위(바이트)로, 나머지는 패킷으로 맞춘다.
        # 순수 ACK는 LRO가 합칠 수 있어 누락 판정에서 뺀다. 재전송(같은 SYN 3번 등)은 몇 번째인지까지 키에 넣어 한 번씩 센다.
        d = self.get(cid); P = d['points']; N = len(P); lim, cut, T, R = 60000, False, [{} for _ in P], [{} for _ in P]; win, cnt = [None] * N, [{} for _ in P]
        for n in range(N):
            occ = {}
            for i, q in enumerate(analyzer.pcap_packets(self.path(cid, n), inner=True)):       # vmnic의 Geneve는 안쪽 프레임으로 맞춘다
                if i >= lim: cut = True; break
                win[n] = (win[n][0] if win[n] else q['t'], q['t'])
                if not q.get('src'): continue
                f5 = (q['src'], q.get('sport'), q['dst'], q.get('dport'), q['proto']); cnt[n][f5] = cnt[n].get(f5, 0) + 1
                if q['proto'] == 'tcp' and 'seq' in q:
                    if q.get('plen', 0) > 0: R[n].setdefault(f5, []).append([q['seq'], q['seq'] + q['plen']]); k = ('D', q['seq'], q['seq'] + q['plen'])
                    elif set(q.get('flags', '')) & set('SFR'): k = ('C', q['seq'], q['flags'])
                    else: continue
                else: k = ('P', q.get('ipid'), q.get('plen'))
                o = occ[f5, k] = occ.get((f5, k), -1) + 1; T[n][f5, k, o] = q['t']
            for f5, v in R[n].items():
                v.sort(); m = []
                for x in v:
                    if m and x[0] <= m[-1][1]: m[-1][1] = max(m[-1][1], x[1])
                    else: m.append(list(x))
                R[n][f5] = m
        def has(b, f5, k, o):
            if (f5, k, o) in T[b]: return True
            return k[0] == 'D' and any(x[0] <= k[1] and k[2] <= x[1] for x in R[b].get(f5, ()))
        off = {}
        for a in range(N):
            for b in range(N):
                if a == b: continue
                z = sorted(T[b][k] - T[a][k] for k in T[a].keys() & T[b].keys())
                off[a, b] = 0.0 if P[a].get('dev') and P[a].get('dev') == P[b].get('dev') else z[len(z) // 2] if len(z) >= 3 else None
        F = {}
        for n in range(N):
            for f5, c in cnt[n].items(): F.setdefault(f5, {'n': [0] * N, 'miss': [0] * N, 'gone': [0] * N, 'keys': set()})['n'][n] = c
            for f5, k, o in T[n]: F[f5]['keys'].add((k, o))
        for f5, f in F.items():
            for b in range(N):
                pair = [a for a in range(N) if a != b and P[a].get('base') and P[a].get('base') == P[b].get('base') and f['n'][a]]      # 같은 vNIC의 DFW 전 · 후
                wb, m = win[b], .3
                if not wb: wb, m = next((win[a] for a in pair if win[a]), None), 0      # DFW 후 단계가 0건이면 같은 vNIC 전 단계의 시간을 그대로 쓴다
                if not wb: continue
                absent = not f['n'][b]; lost = []
                for k, o in f['keys']:
                    if has(b, f5, k, o): continue
                    for a in (pair or range(N)) if absent else range(N):
                        if a == b or (f5, k, o) not in T[a]: continue
                        dt = off.get((a, b))
                        if dt is None:
                            if not absent: continue
                            dt = 0.0                                   # 이 지점에 흐름이 아예 없으면 장비 시계(NTP)를 그대로 믿는다
                        if wb[0] + m <= T[a][f5, k, o] + dt <= wb[1] - m: lost.append(k); break
                if absent and not pair: f['gone'][b] = len(lost); continue      # 경로 밖일 수도 있어 누락과 따로 센다
                # 큰 조각 하나와 작은 조각 여러 개가 같은 바이트를 가리킬 수 있어 겹치는 것은 한 번만 센다
                e = -1
                for k in sorted((k for k in lost if k[0] == 'D'), key=lambda k: k[1:]):
                    if k[1] >= e: f['miss'][b] += 1
                    e = max(e, k[2])
                f['miss'][b] += sum(1 for k in lost if k[0] != 'D')
        rows = sorted(({'src': '%s:%s' % (k[0], k[1] or ''), 'dst': '%s:%s' % (k[2], k[3] or ''), 'proto': k[4], 'n': f['n'], 'miss': f['miss'], 'gone': f['gone'], 'uniq': max(f['n'])} for k, f in F.items()), key=lambda r: (-sum(r['miss']) - sum(r['gone']), -r['uniq']))
        pk = [sum(cnt[n].values()) for n in range(N)]; shared = sum(1 for f in F.values() if sum(1 for c in f['n'] if c) >= 2)
        miss = [sum(f['miss'][n] for f in F.values()) for n in range(N)]; gone = [sum(1 for f in F.values() if f['gone'][n]) for n in range(N)]
        dfw = [n for n in range(N) if P[n].get('stage') == 'post' and miss[n]]       # 같은 vNIC의 DFW 전에는 있고 후에는 없다 = DFW가 막았다
        empty = [P[n]['name'] for n in range(N) if not pk[n] and n not in dfw]
        note = ['Not seen at %s: blocked, or that point is not on its path (%d flows)' % (P[n]['name'], gone[n]) for n in range(N) if gone[n]]
        note += ['Dropped by DFW: seen at %s but not at %s (%d packets)' % (', '.join(P[a]['name'] for a in range(N) if a != n and P[a].get('base') == P[n].get('base')), P[n]['name'], miss[n]) for n in dfw]
        drop = [n for n in range(N) if P[n].get('dropped')]
        note += ['%s: the capture itself dropped %d packets, so loss at this point is not reliable' % (P[n]['name'], P[n]['dropped']) for n in drop]
        if empty: verdict, why = 'cannot', 'No packets were captured at %s, so loss between points cannot be judged. Check the filter of that point and whether the traffic passes it' % ', '.join(empty)
        elif not shared and not dfw: verdict, why = 'cannot', 'The points captured different traffic (no flow was seen at two or more points), so loss cannot be judged. Use the same filter at every point'
        elif any(miss): verdict, why = 'loss', ''
        elif any(gone): verdict, why = 'partial', ''
        else: verdict, why = 'ok', 'Every packet seen at one point was also seen at the others while both were capturing (%d shared flows)' % shared
        why = '. '.join(filter(None, [why] + note))
        return {'points': [p['name'] for p in P], 'rows': rows[:300], 'total': len(rows), 'cut': cut, 'miss': miss, 'gone': gone, 'unreliable': drop, 'pk': pk, 'shared': shared, 'verdict': verdict, 'why': why}

    def packets(self, cid, n, limit=400):
        out, t0 = [], None
        for q in analyzer.pcap_packets(self.path(cid, n)):
            t0 = q['t'] if t0 is None else t0
            out.append({'t': round(q['t'] - t0, 6), 'proto': q.get('proto'), 'src': '%s:%s' % (q.get('src', ''), q.get('sport', '')), 'dst': '%s:%s' % (q.get('dst', ''), q.get('dport', '')), 'flags': q.get('flags', ''), 'seq': q.get('seq'), 'len': q.get('len'), 'ttl': q.get('ttl')})
            if len(out) >= limit: break
        return out
