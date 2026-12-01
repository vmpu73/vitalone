"""장비에서 띄운 작업의 대장. 시작 전에 적고, 끝난 뒤 장비에 남은 프로세스가 없는지 확인해 지운 다음에만 대장에서 뺀다.
표식: ESX는 셸 명령줄의 'VONE-<tag>', Edge는 환경 변수 'VONE=<tag>'. 표식이 있는 프로세스 묶음만 건드린다."""
import re, secrets, time

PS = re.compile(r'^(\d+)\s+(\d+)\s+(\S+)\s+(\d+)\s+(\d+)\s*(.*)')
EDGE = "for f in $(grep -lsa 'VONE=%s' /proc/[0-9]*/environ 2>/dev/null); do p=${f#/proc/}; p=${p%%/environ}; echo $p $(tr '\\0' ' ' < /proc/$p/cmdline 2>/dev/null | cut -c1-80); done"


class Jobs:
    def __init__(self, store, fab):
        self.store, self.fab, self.live = store, fab, set()      # live: 이 프로세스가 지금 돌리고 있는 작업
        store.db.executescript('create table if not exists job(tag text primary key, dev text, kind text, what text, t real, ttl integer, who text, note text);')

    def begin(self, dev, kind, what, ttl, who=''):
        tag = 'vo' + secrets.token_hex(5); self.store.q('insert into job values(?,?,?,?,?,?,?,?)', tag, dev, kind, what, time.time(), int(ttl), who, ''); self.live.add(tag); return tag

    @staticmethod
    def wrap(kind, tag, cmd):
        """host: 셸이 남아 명령줄에 표식을 들고 있게 한다. edge: 자식까지 물려받는 환경 변수."""
        return ': VONE-%s; { %s; }; exit $?' % (tag, cmd) if kind == 'host' else 'export VONE=%s; %s' % (tag, cmd)

    @staticmethod
    def left(ssh, kind, tag):
        """표식이 붙은 채 장비에 남은 프로세스 [(pid, 이름)]"""
        if kind != 'host':
            return [tuple((l.split(None, 1) + [''])[:2]) for l in ssh.run(EDGE % tag, timeout=20).splitlines() if l.strip()[:1].isdigit()]
        g = {m.group(4) for m in (PS.match(l) for l in ssh.run("ps -cg | grep 'VONE-%s' | grep -v grep" % tag, timeout=20).splitlines()) if m and m.group(4) != '0'}
        if not g: return []
        return sorted({(m.group(2), m.group(3)) for m in (PS.match(l) for l in ssh.run("ps -cg | grep -E ' (%s) '" % '|'.join(sorted(g)), timeout=20).splitlines()) if m and m.group(4) in g})

    def clean(self, ssh, kind, tag='vo'):
        """남은 것이 있으면 INT → KILL 순서로 끝내고 다시 확인한다. (처음 찾은 것, 끝내 남은 것)"""
        a = self.left(ssh, kind, tag)
        if not a: return [], []
        ids = ' '.join(sorted({p for p, _ in a}))
        ssh.run('kill -INT %s 2>/dev/null; sleep 1' % ids, timeout=20); b = self.left(ssh, kind, tag)
        if b: ssh.run('kill -9 %s 2>/dev/null; sleep 1' % ' '.join(sorted({p for p, _ in b})), timeout=20); b = self.left(ssh, kind, tag)
        return a, b

    def end(self, tag, ssh=None):
        """작업이 끝난 뒤 호출. 확인이 끝나야 대장에서 지운다. 확인하지 못하면 대장에 남겨 화면에 보인다."""
        self.live.discard(tag); r = self.store.q('select * from job where tag=?', tag)
        if not r: return None
        j = r[0]
        try:
            a, b = self.clean(ssh or self.fab().ssh(j['kind'], j['dev']), j['kind'], tag)
            if b: raise RuntimeError('still running: ' + ', '.join('%s %s' % x for x in b)[:160])
            self.store.q('delete from job where tag=?', tag)
            if a: self.store.audit(j['who'] or 'system', 'cleanup', dev=j['dev'], job=j['what'], ended=[n for _, n in a][:8])
            return {'found': len(a), 'left': 0}
        except Exception as e:
            self.store.q('update job set note=? where tag=?', str(e)[:200] or type(e).__name__, tag); return {'error': str(e)}

    def rows(self):
        now = time.time()
        return [dict(tag=j['tag'], dev=j['dev'], kind=j['kind'], what=j['what'], t=j['t'], who=j['who'], note=j['note'], expires=j['t'] + j['ttl'], expired=now > j['t'] + j['ttl'] + 30, running=j['tag'] in self.live) for j in self.store.q('select * from job order by t')]

    def sweep(self):
        """대장에 남은 작업(앱이 죽었거나 확인에 실패한 것)을 다시 확인한다. 지금 도는 작업은 건드리지 않는다."""
        out = []
        for j in self.store.q('select * from job order by t'):
            if j['tag'] in self.live: continue
            r = self.end(j['tag']) or {}
            out.append(dict(dev=j['dev'], what=j['what'], **r))
        return out

    def verify(self, dev, kind):
        """장비 한 대에 VitalOne 표식이 붙은 프로세스가 하나도 없는지 확인(있으면 정리)."""
        a, b = self.clean(self.fab().ssh(kind, dev), kind, 'vo'); return {'dev': dev, 'found': len(a), 'left': len(b)}
