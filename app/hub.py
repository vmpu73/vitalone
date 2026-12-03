"""여러 NSX 인스턴스를 하나로 묶는다.

NSX마다 Fabric 하나(내부는 NSX 한 대 기준 그대로). 첫 NSX의 개체 ID는 예전 그대로이고, 두 번째부터는
ID 앞에 인스턴스 표시(n2~ 같은)가 붙어 겹치지 않는다. 허브는 ID를 보고 그 개체의 Fabric으로 보낸다.
vCenter는 각 NSX의 compute manager 목록(/api/v1/fabric/compute-managers)과 주소 또는 인증서 지문을 맞춰 배정한다.
"""
import socket, threading, time
from devices import Fabric


def pxof(i): return 'n%s~' % i if str(i) not in ('', '1') else ''


def owner(fabs, k):
    """ID(또는 개체)의 Fabric. 표시가 없으면 첫 NSX."""
    i = k.get('id', '') if isinstance(k, dict) else str(k or '')
    for f in fabs[1:]:
        if i.startswith(f.px): return f
    return fabs[0]


class MView:
    """Fabric마다 있는 사전(idx, vcs, tops, vc)을 하나처럼 읽는다."""
    def __init__(s, h, a): s.h, s.a = h, a
    def _all(s): return [getattr(f, s.a) for f in s.h.fabs]
    def _one(s, k):
        f = owner(s.h.fabs, k) if s.a in ('idx', 'tops') else None
        if f is not None and k in getattr(f, s.a): return getattr(f, s.a)
        return next((d for d in s._all() if k in d), None)
    def get(s, k, d=None): m = s._one(k); return m[k] if m is not None else d
    def __getitem__(s, k):
        m = s._one(k)
        if m is None: raise KeyError(k)
        return m[k]
    def __contains__(s, k): return s._one(k) is not None
    def pop(s, k, *d): m = s._one(k); return m.pop(k) if m is not None else (d[0] if d else (_ for _ in ()).throw(KeyError(k)))
    def keys(s): return [k for d in s._all() for k in list(d)]
    def values(s): return [v for d in s._all() for v in list(d.values())]
    def items(s): return [kv for d in s._all() for kv in list(d.items())]
    def __iter__(s): return iter(s.keys())
    def __len__(s): return sum(len(d) for d in s._all())
    def __bool__(s): return len(s) > 0


class Stop:
    def __init__(s, h): s.h = h
    def set(s): [f.sstop.set() for f in s.h.fabs]
    def clear(s): [f.sstop.clear() for f in s.h.fabs]
    def is_set(s): return any(f.sstop.is_set() for f in s.h.fabs)


class Hub:
    def __init__(self, store, c):
        self.store, self.c = store, c; vm = store.get('vcmap') or {}; on = [n for n in c.get('nsxs') or [] if not n.get('off')]
        self.insts = [{'px': '', 'id': '1', 'name': c.get('name') or c.get('manager'), 'manager': c.get('manager')}] + [{'px': pxof(n['id']), 'id': n['id'], 'name': n.get('name') or n['manager'], 'manager': n['manager']} for n in on]
        own = lambda px: [v for v in c.get('vcenters') or [] if vm.get(v['id'], '') == px or (px == '' and vm.get(v['id'], '') not in [i['px'] for i in self.insts])]
        self.fabs = [Fabric(store, dict(c, vcenters=own('')), '')]
        for n in on: self.fabs.append(Fabric(store, dict(c, manager=n['manager'], nsx_user=n['nsx_user'], nsx_pw=n['nsx_pw'], verify=n.get('verify'), fp=n.get('fp', ''), name=n.get('name', ''), vcenters=own(pxof(n['id']))), pxof(n['id'])))
        self.idx, self.vcs, self.tops = MView(self, 'idx'), MView(self, 'vcs'), MView(self, 'tops'); self.sstop = Stop(self); self._t = (None, None)
        self.lk = threading.Lock(); self._hf = None; self._ipk = (None, {})
        for f in self.fabs: f.peers = lambda: self.fabs
        for f in self.fabs[1:]: f.mem = self.fabs[0].mem      # 화면에서 로그인한 장비 암호는 모든 인스턴스가 같이 쓴다

    # 첫 NSX와 같은 이름의 속성은 첫 NSX의 것. 함수는 첫 인자가 개체(또는 ID)면 그 개체의 Fabric이 실행한다.
    def __getattr__(self, n):
        if n.startswith('__'): raise AttributeError(n)
        v = getattr(self.fabs[0], n)
        if not callable(v): return v
        def run(*a, **k): return getattr(self.pick(*a), n)(*a, **k)
        return run

    def ipown(self, ip):
        """장비 IP(Edge · 호스트 · Manager)가 속한 Fabric"""
        t = self.tree_; key = t and t.get('t')
        if self._ipk[0] != key or ip not in self._ipk[1]:
            m = {}
            for f in self.fabs:
                for x in list(f.idx.values()):
                    if x.get('kind') in ('edge', 'host', 'mgr') and x.get('ip'): m.setdefault(x['ip'], f)
            self._ipk = (key, m)
        return self._ipk[1].get(ip)

    def pick(self, *a):
        """인자로 실행할 Fabric을 고른다: 개체 · 표시가 붙은 ID · 장비 IP 순서. 못 고르면 첫 NSX."""
        if len(self.fabs) == 1: return self.fabs[0]
        for x in a[:3]:
            if isinstance(x, dict) and 'id' in x: return owner(self.fabs, x)
            if isinstance(x, str) and '~' in x[:6]: return owner(self.fabs, x)
            if isinstance(x, str) and x[:1].isdigit():
                f = self.ipown(x)
                if f: return f
        return self.fabs[0]

    def split_ids(self, ids):
        g = {}
        for i in ids: g.setdefault(owner(self.fabs, str(i).split('#')[0]), []).append(i)
        return g

    def need(self, ids): return [z for f, L in self.split_ids(ids).items() for z in f.need(L)]

    def edgeload(self, ids):
        R = [f.edgeload(L) for f, L in self.split_ids(ids).items()]
        return {'t': time.time(), 'rows': [z for r in R for z in r['rows']]}

    @property
    def hprog(self): return getattr(self._hf or self.fabs[0], 'hprog', None)

    @property
    def hstop(self):
        h = self
        class _S:
            def set(s):
                h._hcancel = True
                for f in h.fabs:
                    e = getattr(f, 'hstop', None)
                    if e: e.set()
            def is_set(s): return getattr(h, '_hcancel', False)
        return _S()

    def health(self, diag, ids, c):
        """인스턴스마다 그 인스턴스의 장비와 NSX 단위 검사를 돌려 합친다."""
        if len(self.fabs) == 1: self._hf = self.fabs[0]; return diag.health(self.fabs[0], ids, c)
        g = self.split_ids(ids); inst = bool(set(c) & {'n.mgr', 'n.alarm', 'n.vc'}); D = []; self._hcancel = False
        for f in self.fabs:
            if self._hcancel: break
            L = set(g.get(f, []))
            if not L and not inst or not f.tree_: continue
            self._hf = f; d = diag.health(f, L, c); nm = self.name(f)
            for z in d['find'] + d['objs']:
                if not z.get('id'): z['name'] = '%s · %s' % (nm, z['name'])
            D.append(d)
        if not D: raise ValueError('Read the inventory first')
        o = dict(D[0]); sev = {'bad': 0, 'warn': 1, 'unk': 2, 'ok': 3}
        o['find'] = sorted([z for d in D for z in d['find']], key=lambda z: (sev.get(z['sev'], 9), z['cat'])); o['objs'] = [z for d in D for z in d['objs']]
        for k in ('ok', 'edges', 'hosts', 'ne', 'nh', 'mgr'):
            if isinstance(o.get(k), (int, float)): o[k] = sum(d.get(k) or 0 for d in D)
        o['ids'] = [i for d in D for i in d['ids']]; o['cancelled'] = any(d.get('cancelled') for d in D); return o

    def logical(self, watch):
        o = []
        for f in self.fabs:
            if not f.tree_: continue
            L = watch.logical(f)
            for x in L: x['inst'] = f.px
            o += L
        return o

    def watch_read(self, watch, ids):
        if len(self.fabs) == 1: return watch.read(self.fabs[0], ids)
        g = {}
        for i in ids:
            f = owner(self.fabs, i)
            if i.startswith('ds:'): f = self.vc_owner(i.split(':')[1])
            g.setdefault(f, []).append(i)
        R = [watch.read(f, L) for f, L in g.items() if f.tree_]
        if not R: return watch.read(self.fabs[0], [])
        return merge_read(R)

    def of(self, k): return owner(self.fabs, k)
    def by_px(self, px): return next((f for f in self.fabs if f.px == px), None)

    def vc_owner(self, vid): return next((f for f in self.fabs if vid in f.vcs), self.fabs[0])

    @property
    def nsx(self): return self.fabs[0].nsx

    @property
    def jobs(self): return self.fabs[0].jobs

    @jobs.setter
    def jobs(self, j):
        for f in self.fabs: f.jobs = j

    @property
    def vc(self): return {k: v for f in self.fabs for k, v in (f.vc or {}).items()}

    @property
    def tree_(self):
        """인스턴스마다 읽은 트리를 하나로 합친다. 맨 위 개체에 inst(인스턴스 표시)를 단다."""
        T = [f.tree_ for f in self.fabs]
        if not any(T): return None
        key = tuple((id(t), t and t.get('t'), t and len(t.get('hosts', ())), t and len(t.get('edges', ()))) for t in T)
        if self._t[0] == key: return self._t[1]
        base = next(t for t in T if t); o = dict(base, mgr=[], edges=[], hosts=[], vc={}, insts=[])
        cnt = {}
        for f, t, i in zip(self.fabs, T, self.insts):
            o['insts'].append(dict(i, version=(t or {}).get('version', ''), t=(t or {}).get('t'), synced=bool(t), vcs=sorted(f.vcs), err=getattr(f, 'err', '')))
            if not t: continue
            for k in ('mgr', 'edges'):
                for x in t.get(k, []): x['inst'] = f.px
                o[k] += t.get(k, [])
            o['hosts'] += t.get('hosts', []); o['vc'].update(t.get('vc') or {})
            for k, v in (t.get('cnt') or {}).items(): cnt[k] = cnt.get(k, 0) + v
        o['cnt'] = cnt; o['over'] = '; '.join(t['over'] for t in T if t and t.get('over')); o['t'] = max(t['t'] for t in T if t)
        o['version'], o['manager'] = (T[0] or {}).get('version', ''), self.c.get('manager')
        self._t = (key, o); return o

    @tree_.setter
    def tree_(self, v): self.fabs[0].tree_ = v

    @property
    def raw(self): return self.fabs[0].raw

    def topo(self):
        """목록 화면용: 모든 NSX의 구성을 합친 것(IP 위치 찾기는 for_ip로 고른 인스턴스의 topo를 쓴다)."""
        if len(self.fabs) == 1: return self.fabs[0].topo()
        import diag
        key = tuple((f.topo_[0], id(f.raw)) for f in self.fabs)
        if getattr(self, '_tp', (None,))[0] != key:
            R = [f.raw for f in self.fabs if f.raw]
            if not R: raise RuntimeError('Sync the inventory first (Sync Inventory)')
            raw = {k: [x for r in R for x in r.get(k, [])] for k in diag.Topo.LISTS}; self._tp = (key, diag.Topo(self.fabs[0], raw))
        return self._tp[1]

    def for_ip(self, *ips):
        """IP가 VM 또는 세그먼트로 잡히는 NSX. 못 찾으면 첫 NSX."""
        for ip in ips:
            for f in self.fabs:
                try: z = f.topo().locate(ip)
                except Exception: continue
                if z.get('vm') or z.get('seg') or z.get('vs'): return f
        return self.fabs[0]

    # 인스턴스 전체에 하는 일
    def each(self, fn):
        out = []
        for f in self.fabs:
            try: out.append((f, fn(f), None))
            except Exception as e: out.append((f, None, e))
        return out

    def reap(self, *a, **k):
        for f in self.fabs: f.reap(*a, **k)

    def opened(self): return sum(f.opened() for f in self.fabs)
    def close(self):
        for f in self.fabs: f.close()

    def restore(self):
        for f in self.fabs: f.restore()

    def save(self):
        for f in self.fabs:
            if f.tree_: f.save()

    def name(self, f): return next((i['name'] for i in self.insts if i['px'] == f.px), f.c.get('manager'))

    def map_vcs(self):
        """NSX마다 compute manager 목록을 읽어 등록한 vCenter와 맞춘다. 배정이 바뀌면 vCenter를 그 Fabric으로 옮긴다."""
        regs = [v for f in self.fabs for v in f.vcs.values()]
        def ips(a):
            try: return {x[4][0] for x in socket.getaddrinfo(a, 443)}
            except OSError: return set()
        rip = {v.c['id']: ips(v.c['addr']) | {v.c['addr'].lower()} for v in regs}; cms, vm, got = {}, dict(self.store.get('vcmap') or {}), {}
        for f in self.fabs:
            try: L = f.nsx.all('/api/v1/fabric/compute-managers')
            except Exception as e: cms[f.px] = {'err': str(e), 'list': []}; continue
            out = []
            for m in L:
                srv = str(m.get('server', '')); fp = ((m.get('credential') or {}).get('thumbprint') or '').upper(); a = ips(srv) | {srv.lower()}
                hit = next((v.c['id'] for v in regs if (fp and fp == (v.c.get('fp') or '').upper()) or (a & rip[v.c['id']])), '')
                if hit: got.setdefault(hit, []).append(f.px)
                st = (m.get('origin_properties') or [])
                out.append({'server': srv, 'name': m.get('display_name', srv), 'type': m.get('origin_type', ''), 'vc': hit, 'ver': next((p.get('value') for p in st if p.get('key') == 'version'), '')})
            cms[f.px] = {'list': out, 't': time.time()}
        for vid, L in got.items(): vm[vid] = L[0]      # 여러 NSX가 같은 vCenter를 등록했으면 먼저 등록한 인스턴스(첫 NSX 우선)
        for vid in list(vm):
            if vid not in rip: vm.pop(vid)
        for k in cms:
            for m in cms[k]['list']: m['also'] = [p for p in got.get(m['vc'], []) if p != k] if m['vc'] else []
        self.store.put('vcmap', vm); self.store.put('cms', cms)
        for v in regs:      # 배정이 바뀐 vCenter를 옮긴다
            want = self.by_px(vm.get(v.c['id'], '')) or self.fabs[0]; cur = self.vc_owner(v.c['id'])
            if want is not cur: cur.vcs.pop(v.c['id'], None); cur.vcinv.pop(v.c['id'], None); want.vcs[v.c['id']] = v
        return vm, cms

    def sync(self, scope='all', step=lambda *a: None):
        """scope: all · nsx(모든 NSX) · nsx:<표시>(그 NSX만) · vCenter id."""
        if scope.startswith('nsx:'):
            f = self.by_px(scope[4:])
            if not f: raise RuntimeError('NSX instance not found')
            try: self.map_vcs()
            except Exception: pass
            return f.sync('nsx', step)
        if scope not in ('all', 'nsx'): return self.vc_owner(scope).sync(scope, step)
        try: step('Matching vCenters to NSX instances'); self.map_vcs()
        except Exception: pass
        R, errs = [], []
        for n, f in enumerate(self.fabs):
            nm = self.name(f); w = (lambda s, nm=nm: step('%s: %s' % (nm, s))) if len(self.fabs) > 1 else step
            if self.sstop.is_set(): break
            try: R.append(f.sync(scope, w)); f.err = ''
            except Exception as e:
                f.err = str(e); errs.append('%s: %s' % (nm, e))
                if len(self.fabs) == 1 or not f.tree_ and n == 0 and not any(g.tree_ for g in self.fabs[1:]): raise
        if not R: raise RuntimeError('; '.join(errs) or 'Cancelled')
        d = dict(R[0]); d['cnt'] = {}
        for r in R:
            for k, v in (r.get('cnt') or {}).items(): d['cnt'][k] = d['cnt'].get(k, 0) + v
        for k in ('add', 'del'): d[k] = [x for r in R for x in r.get(k) or []][:200]
        for k in ('nadd', 'ndel'):
            if k in d: d[k] = sum(r.get(k) or 0 for r in R)
        d['sec'] = round(sum(r.get('sec') or 0 for r in R), 1); d['over'] = '; '.join(r['over'] for r in R if r.get('over'))
        if errs: d['err'] = '; '.join(errs)
        return d


def merge_read(R):
    """watch.read 결과 여러 개를 하나로. 사전은 합치고 숫자는 더한다."""
    o = {}
    for r in R:
        if not isinstance(r, dict): continue
        for k, v in r.items():
            if k not in o: o[k] = v
            elif isinstance(v, dict) and isinstance(o[k], dict): o[k] = dict(o[k], **v)
            elif isinstance(v, (int, float)) and isinstance(o[k], (int, float)) and not isinstance(v, bool): o[k] = o[k] + v
            elif isinstance(v, list) and isinstance(o[k], list): o[k] = o[k] + v
    return o
