"""설정 · 사용자 · 이력 저장소. 장비 암호는 Fernet으로 암호화해 저장한다."""
import hashlib, hmac, json, os, secrets, sqlite3, threading, time
from cryptography.fernet import Fernet

ROLES = {'viewer': 1, 'operator': 2, 'admin': 3}   # 조회 / 캡처 / 설정


class Sessions(dict):
    """로그인 세션. 서비스가 재시작해도 로그인이 유지되도록 DB에도 둔다. 토큰은 저장하지 않고 SHA-256만 저장한다."""
    def __init__(self, store):
        super().__init__(); self.st = store
        store.db.execute('delete from session where exp<?', (time.time(),)); store.db.commit()
        for r in store.db.execute('select * from session').fetchall(): dict.__setitem__(self, r['h'], {'name': r['name'], 'role': r['role'], 'must': r['must'], 'exp': r['exp']})

    @staticmethod
    def _k(tok): return hashlib.sha256(str(tok).encode()).hexdigest()

    def __setitem__(self, tok, v):
        k = self._k(tok); dict.__setitem__(self, k, v); self.st.q('insert or replace into session values(?,?,?,?,?)', k, v['name'], v['role'], int(bool(v.get('must'))), v['exp'])

    def get(self, tok, default=None): return dict.get(self, self._k(tok), default)

    def pop(self, tok, default=None):
        k = self._k(tok); self.st.q('delete from session where h=?', k); return dict.pop(self, k, default)

    def drop(self, name):
        for k in [k for k, v in self.items() if v['name'] == name]: dict.pop(self, k, None)
        self.st.q('delete from session where name=?', name)


class Store:
    def __init__(self, root):
        os.makedirs(root, mode=0o700, exist_ok=True)
        os.chmod(root, 0o700)
        self.root, self.lock = root, threading.RLock()
        k = os.path.join(root, 'secret.key')
        if not os.path.exists(k):
            fd = os.open(k, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, Fernet.generate_key()); os.close(fd)
        self.f = Fernet(open(k, 'rb').read())
        self.db = sqlite3.connect(os.path.join(root, 'app.db'), check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.executescript('''
          create table if not exists user(name text primary key, hash text, role text);
          create table if not exists conf(k text primary key, v blob);
          create table if not exists audit(t real, who text, what text, detail text);
          create table if not exists cap(id text primary key, t real, who text, state text, doc text);
          create table if not exists span(edge text, sid integer, lif text, primary key(edge, sid));
          create table if not exists hostkey(host text primary key, fp text);''')
        have = {x[1] for x in self.db.execute('pragma table_info(user)')}
        for c, d in (('off', 'integer default 0'), ('must', 'integer default 0'), ('last', 'real default 0')):
            if c not in have: self.db.execute('alter table user add column %s %s' % (c, d))
        self.db.commit()
        self.db.execute('create table if not exists session(h text primary key, name text, role text, must integer, exp real)'); self.db.commit()
        self.sessions, self.fails = Sessions(self), {}

    def q(self, sql, *a):
        with self.lock:
            r = self.db.execute(sql, a).fetchall(); self.db.commit()
            return [dict(x) for x in r]

    # 사용자
    @staticmethod
    def _h(pw, salt):
        return hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), 600000).hex()

    def set_user(self, name, pw, role, must=0):
        n = (self.get('settings') or {}).get('pw_min', 10)
        if role not in ROLES or len(pw) < n or not name: raise ValueError('Invalid role, or the password is shorter than %d characters' % n)
        s = secrets.token_hex(16)
        self.q('insert into user(name,hash,role,must) values(?,?,?,?) on conflict(name) do update set hash=excluded.hash, role=excluded.role, must=excluded.must', name, s + '$' + self._h(pw, s), role, must)
        self.kick(name)

    def kick(self, name): self.sessions.drop(name)

    def users(self): return self.q('select name,role,off,must,last from user order by name')

    def edit_user(self, name, **k):
        """권한, 사용 중지, 삭제. 사용할 수 있는 관리자가 한 명도 남지 않는 변경은 막는다."""
        with self.lock:
            u = next((x for x in self.users() if x['name'] == name), None)
            if not u: raise ValueError('Account not found')
            if 'role' in k and k['role'] not in ROLES: raise ValueError('Invalid role')
            n = dict(u, **k)
            if u['role'] == 'admin' and not u['off'] and (k.get('delete') or n['off'] or n['role'] != 'admin') and not any(x['role'] == 'admin' and not x['off'] for x in self.users() if x['name'] != name): raise ValueError('The last administrator cannot be changed or deleted')
            if k.get('delete'): self.q('delete from user where name=?', name)
            else: self.q('update user set role=?, off=? where name=?', n['role'], int(bool(n['off'])), name)
            self.kick(name)

    def login(self, name, pw, ip):
        key = (name, ip); n, until = self.fails.get(key, (0, 0))
        if until > time.time():
            raise PermissionError('Locked after repeated failed logins. Try again later')
        r = self.q('select * from user where name=?', name)
        salt, h = r[0]['hash'].split('$') if r else ('00' * 16, '')
        if not hmac.compare_digest(self._h(pw, salt), h):
            c = self.get('settings') or {}; m = c.get('lock_n', 5); n += 1; self.fails[key] = (0 if n >= m else n, time.time() + 60 * c.get('lock_min', 5) if n >= m else 0)
            raise PermissionError('Incorrect username or password')
        if r[0]['off']: raise PermissionError('This account is disabled')
        self.fails.pop(key, None); self.q('update user set last=? where name=?', time.time(), name); t = secrets.token_urlsafe(32)
        self.sessions[t] = {'name': name, 'role': r[0]['role'], 'must': r[0]['must'], 'exp': time.time() + 3600 * (self.get('settings') or {}).get('session_h', 8)}
        return t

    def who(self, tok):
        s = self.sessions.get(tok)
        return s if s and s['exp'] > time.time() else None

    # 설정
    def get(self, k, default=None):
        r = self.q('select v from conf where k=?', k)
        return json.loads(self.f.decrypt(r[0]['v'])) if r else default

    def put(self, k, v):
        self.q('insert or replace into conf values(?,?)', k, self.f.encrypt(json.dumps(v).encode()))

    def audit(self, who, what, **kw):
        self.q('insert into audit values(?,?,?,?)', time.time(), who, what, json.dumps(kw, ensure_ascii=False))

    # SSH 호스트 키: 처음 본 키를 기억하고, 바뀌면 거부한다
    def check_hostkey(self, host, fp):
        r = self.q('select fp from hostkey where host=?', host)
        if not r:
            self.q('insert into hostkey values(?,?)', host, fp)
        elif r[0]['fp'] != fp:
            raise RuntimeError('The SSH host key of %s has changed. Verify it and reset the key in Integrations' % host)
