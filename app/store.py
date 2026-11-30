"""설정 · 사용자 · 이력 저장소. 장비 암호는 Fernet으로 암호화해 저장한다."""
import hashlib, hmac, json, os, secrets, sqlite3, threading, time
from cryptography.fernet import Fernet

ROLES = {'viewer': 1, 'operator': 2, 'admin': 3}   # 조회 / 캡처 / 설정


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
        self.sessions, self.fails = {}, {}

    def q(self, sql, *a):
        with self.lock:
            r = self.db.execute(sql, a).fetchall(); self.db.commit()
            return [dict(x) for x in r]

    # 사용자
    @staticmethod
    def _h(pw, salt):
        return hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), 600000).hex()

    def set_user(self, name, pw, role):
        if role not in ROLES or len(pw) < 10 or not name:
            raise ValueError('역할이 올바르지 않거나 암호가 10자보다 짧습니다')
        s = secrets.token_hex(16)
        self.q('insert or replace into user values(?,?,?)', name, s + '$' + self._h(pw, s), role)
        self.sessions = {k: v for k, v in self.sessions.items() if v['name'] != name}

    def login(self, name, pw, ip):
        key = (name, ip); n, until = self.fails.get(key, (0, 0))
        if until > time.time():
            raise PermissionError('로그인 실패가 반복되어 5분간 잠겼습니다')
        r = self.q('select * from user where name=?', name)
        salt, h = r[0]['hash'].split('$') if r else ('00' * 16, '')
        if not hmac.compare_digest(self._h(pw, salt), h):
            n += 1; self.fails[key] = (0 if n >= 5 else n, time.time() + 300 if n >= 5 else 0)
            raise PermissionError('계정 또는 암호가 맞지 않습니다')
        self.fails.pop(key, None); t = secrets.token_urlsafe(32)
        self.sessions[t] = {'name': name, 'role': r[0]['role'], 'exp': time.time() + 8 * 3600}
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
            raise RuntimeError('%s의 SSH 호스트 키가 바뀌었습니다. 설정에서 확인 후 초기화하십시오' % host)
