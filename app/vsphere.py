"""vCenter 조회 전용 클라이언트(vSphere Web Services). 추가 패키지 없이 목록과 20초 실시간 성능만 읽는다."""
import threading, time, requests, xml.etree.ElementTree as ET
from xml.sax.saxutils import escape


class Pin(requests.adapters.HTTPAdapter):
    """저장할 때 사람이 확인한 인증서 지문과 다르면 접속을 거부한다."""
    def __init__(self, fp): self.fp = fp; super().__init__()
    def init_poolmanager(self, *a, **k): k['assert_fingerprint'] = self.fp; super().init_poolmanager(*a, **k)


def peer(host):
    import socket, ssl, hashlib
    from cryptography import x509
    c = ssl._create_unverified_context()
    try:
        with socket.create_connection((host, 443), 8) as s, c.wrap_socket(s, server_hostname=host) as t: d = t.getpeercert(True)
    except OSError as e: raise ValueError('Could not connect to %s:443 (%s)' % (host, e))
    x = x509.load_der_x509_certificate(d); h = hashlib.sha256(d).hexdigest().upper()
    return {'fp': ':'.join(h[i:i + 2] for i in range(0, 64, 2)), 'subject': x.subject.rfc4514_string(), 'issuer': x.issuer.rfc4514_string(), 'until': x.not_valid_after_utc.timestamp()}


def strip(e):
    for x in e.iter(): x.tag = x.tag.split('}')[-1]
    return e


class VC:
    def __init__(self, c):
        self.c, self.s, self.lock, self.bad, self.ctr, self.sc = c, None, threading.RLock(), 0, None, None; self.last, self.busy = 0, 0

    def _post(self, body):
        import devices; devices.hit('vc')
        c = self.s
        if c is None: raise RuntimeError('The vCenter connection was closed')
        r = c.post('https://%s/sdk' % self.c['addr'], data=('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema"><soapenv:Body>%s</soapenv:Body></soapenv:Envelope>' % body).encode(),
                        headers={'Content-Type': 'text/xml; charset=utf-8', 'SOAPAction': 'urn:vim25/7.0'}, timeout=40)
        try: x = strip(ET.fromstring(r.content))
        except ET.ParseError: raise RuntimeError('Could not read the vCenter response (HTTP %s)' % r.status_code)
        f = x.find('.//Fault')
        if f is not None:
            d = f.find('detail'); k = d[0].tag if d is not None and len(d) else ''
            raise RuntimeError('Incorrect username or password' if 'InvalidLogin' in k else 'NotAuthenticated' if 'NotAuthenticated' in k else f.findtext('faultstring') or k)
        return x.find('Body')[0]

    def call(self, m, this, inner=''):
        from devices import call
        self.busy += 1
        try:
            with call(self.c['addr'], 'vCenter API', m): return self._call(m, this, inner)
        finally: self.busy -= 1; self.last = time.time()

    def _call(self, m, this, inner):
        typ, i = this
        with self.lock:
            for n in (0, 1):
                if not self.s: self.login()
                try: return self._post('<%s xmlns="urn:vim25"><_this type="%s">%s</_this>%s</%s>' % (m, typ, escape(i), inner, m))
                except RuntimeError as e:
                    if str(e) != 'NotAuthenticated' or n: raise
                    self.s = None

    def login(self):
        with self.lock:
            self.busy += 1; self.last = time.time()      # 로그인하는 동안 유휴 연결로 보고 끊지 않게
            try: self._login()
            finally: self.busy -= 1; self.last = time.time()

    def _login(self):
        if time.time() < self.bad: raise RuntimeError('Waiting to retry after vCenter authentication failure')
        self.s = requests.Session(); self.s.verify = bool(self.c.get('verify'))
        if self.c.get('fp'): self.s.mount('https://', Pin(self.c['fp']))
        try:
            x = self._post('<RetrieveServiceContent xmlns="urn:vim25"><_this type="ServiceInstance">ServiceInstance</_this></RetrieveServiceContent>')[0]
            self.sc = {k: (x.find(k).get('type'), x.findtext(k)) for k in ('rootFolder', 'propertyCollector', 'viewManager', 'sessionManager', 'perfManager') if x.find(k) is not None}; self.ver = x.findtext('about/version'); self.build = x.findtext('about/build'); self.name = x.findtext('about/fullName')
            t, i = self.sc['sessionManager']; self._post('<Login xmlns="urn:vim25"><_this type="%s">%s</_this><userName>%s</userName><password>%s</password></Login>' % (t, i, escape(self.c['user']), escape(self.c['pw'])))
        except requests.RequestException as e: self.s = None; raise RuntimeError('Could not connect to %s (%s)' % (self.c['addr'], type(e).__name__))
        except RuntimeError as e:
            self.s = None
            if 'password' in str(e): self.bad = time.time() + 120      # 반복 실패로 계정이 잠기지 않게
            raise

    def close(self):
        """호출 중이면 잠깐 기다렸다가 끊는다. 다른 스레드가 쓰는 세션을 빼앗지 않는다."""
        got = self.lock.acquire(timeout=3); s, self.s = self.s, None
        try:
            if s and got and self.sc:
                t, i = self.sc['sessionManager']
                try: s.post('https://%s/sdk' % self.c['addr'], data=('<?xml version="1.0" encoding="UTF-8"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body><Logout xmlns="urn:vim25"><_this type="%s">%s</_this></Logout></soapenv:Body></soapenv:Envelope>' % (t, i)).encode(), headers={'Content-Type': 'text/xml; charset=utf-8', 'SOAPAction': 'urn:vim25/7.0'}, timeout=8)
                except requests.RequestException: pass
            if s: s.close()
        finally:
            if got: self.lock.release()

    def props(self, types):
        """{형식: [속성]} → {moid: {'_t': 형식, 속성: 요소}}"""
        with self.lock:
            if not self.s: self.login()
            v = self.call('CreateContainerView', self.sc['viewManager'], '<container type="%s">%s</container>%s<recursive>true</recursive>' % (*self.sc['rootFolder'], ''.join('<type>%s</type>' % t for t in types)))[0]
            try:
                ps = ''.join('<propSet><type>%s</type>%s</propSet>' % (t, ''.join('<pathSet>%s</pathSet>' % p for p in a)) for t, a in types.items())
                q = '<specSet>%s<objectSet><obj type="ContainerView">%s</obj><skip>true</skip><selectSet xsi:type="TraversalSpec"><name>v</name><type>ContainerView</type><path>view</path><skip>false</skip></selectSet></objectSet></specSet><options/>' % (ps, v.text)
                r, out = self.call('RetrievePropertiesEx', self.sc['propertyCollector'], q), {}
                while len(r):
                    for o in r[0].findall('objects'): out[o.findtext('obj')] = dict({p.findtext('name'): p.find('val') for p in o.findall('propSet')}, _t=o.find('obj').get('type'))
                    k = r[0].findtext('token')
                    if not k: break
                    r = self.call('ContinueRetrievePropertiesEx', self.sc['propertyCollector'], '<token>%s</token>' % escape(k))
                return out
            finally: self.call('DestroyView', ('ContainerView', v.text))

    def objprops(self, typ, mos, paths):
        """지정한 객체의 속성만 읽는다. 사라진 객체가 있으면 하나씩 다시 읽는다."""
        with self.lock:
            if not self.s: self.login()
            def q(L):
                o = {}
                x = '<specSet><propSet><type>%s</type>%s</propSet>%s</specSet><options/>' % (typ, ''.join('<pathSet>%s</pathSet>' % p for p in paths), ''.join('<objectSet><obj type="%s">%s</obj></objectSet>' % (typ, escape(m)) for m in L))
                for r in self.call('RetrievePropertiesEx', self.sc['propertyCollector'], x):
                    for z in r.findall('objects'): o[z.findtext('obj')] = {p.findtext('name'): p.findtext('val') for p in z.findall('propSet')}
                return o
            try: return q(mos)
            except RuntimeError as e:
                if 'ManagedObjectNotFound' not in str(e) and 'already been deleted' not in str(e) and 'not found' not in str(e).lower(): raise
                o = {}
                for m in mos:
                    try: o.update(q([m]))
                    except RuntimeError: pass
                return o

    def inventory(self):
        o = self.props({'HostSystem': ['name', 'parent', 'summary.runtime.connectionState', 'summary.runtime.powerState', 'summary.runtime.inMaintenanceMode', 'summary.hardware.numCpuCores', 'summary.hardware.cpuMhz', 'summary.hardware.memorySize', 'summary.quickStats.overallCpuUsage', 'summary.quickStats.overallMemoryUsage', 'summary.config.product.version', 'summary.config.product.build', 'config.network.vnic'],
                        'VirtualMachine': ['name', 'runtime.host', 'runtime.powerState', 'config.template', 'guest.ipAddress', 'summary.config.numCpu', 'summary.config.memorySizeMB', 'summary.quickStats.overallCpuUsage', 'summary.quickStats.guestMemoryUsage'],
                        'ClusterComputeResource': ['name'], 'Datastore': ['name', 'summary.capacity', 'summary.freeSpace', 'summary.type', 'summary.accessible']})
        tx = lambda d, k: (d[k].text or '') if d.get(k) is not None else ''
        n = lambda d, k: float(tx(d, k) or 0)
        r = {'hosts': [], 'vms': [], 'clusters': [], 'ds': []}
        for i, d in o.items():
            if d['_t'] == 'HostSystem':
                ips = [x.text for x in d['config.network.vnic'].iter('ipAddress')] if d.get('config.network.vnic') is not None else []
                cap = n(d, 'summary.hardware.numCpuCores') * n(d, 'summary.hardware.cpuMhz'); mem = n(d, 'summary.hardware.memorySize') / 1048576
                r['hosts'].append({'mo': i, 'name': tx(d, 'name'), 'cluster': tx(o.get(tx(d, 'parent'), {}), 'name'), 'ips': ips, 'state': tx(d, 'summary.runtime.connectionState'), 'mm': tx(d, 'summary.runtime.inMaintenanceMode') == 'true', 'cpu': round(100 * n(d, 'summary.quickStats.overallCpuUsage') / cap, 1) if cap else 0, 'mem': round(100 * n(d, 'summary.quickStats.overallMemoryUsage') / mem, 1) if mem else 0, 'cores': int(n(d, 'summary.hardware.numCpuCores')), 'ram': round(mem / 1024), 'ver': tx(d, 'summary.config.product.version'), 'build': tx(d, 'summary.config.product.build')})
            elif d['_t'] == 'VirtualMachine' and tx(d, 'config.template') != 'true':
                r['vms'].append({'mo': i, 'name': tx(d, 'name'), 'host': tx(d, 'runtime.host'), 'on': tx(d, 'runtime.powerState') == 'poweredOn', 'ip': tx(d, 'guest.ipAddress'), 'vcpu': int(n(d, 'summary.config.numCpu')), 'ram': int(n(d, 'summary.config.memorySizeMB')), 'mhz': int(n(d, 'summary.quickStats.overallCpuUsage')), 'mused': int(n(d, 'summary.quickStats.guestMemoryUsage'))})
            elif d['_t'] == 'ClusterComputeResource': r['clusters'].append({'mo': i, 'name': tx(d, 'name')})
            elif d['_t'] == 'Datastore': r['ds'].append({'mo': i, 'name': tx(d, 'name'), 'cap': n(d, 'summary.capacity'), 'free': n(d, 'summary.freeSpace'), 'type': tx(d, 'summary.type'), 'ok': tx(d, 'summary.accessible') == 'true'})
        return r

    def counters(self):
        if not self.ctr:
            t, i = self.sc['perfManager'] if self.sc else (self.login(), self.sc['perfManager'])[1]
            x = self.call('RetrievePropertiesEx', self.sc['propertyCollector'], '<specSet><propSet><type>%s</type><pathSet>perfCounter</pathSet></propSet><objectSet><obj type="%s">%s</obj></objectSet></specSet><options/>' % (t, t, i))
            self.ctr = {'%s.%s.%s' % (c.findtext('groupInfo/key'), c.findtext('nameInfo/key'), c.findtext('rollupType')): c.findtext('key') for c in x.iter('PerfCounterInfo')}
        return self.ctr

    def perf(self, typ, mos, names, n=1):
        """{moid: {이름: [값…]}} — 20초 간격 실시간 값의 합계 인스턴스"""
        k = self.counters(); ids = {k[a]: a for a in names if a in k}
        if len(mos) * len(ids) > 240:      # vCenter는 한 번에 조회할 수 있는 항목 수를 제한한다
            w, out = max(1, 240 // max(1, len(ids))), {}
            for z in range(0, len(mos), w): out.update(self.perf(typ, mos[z:z + w], names, n))
            return out
        q = ''.join('<querySpec><entity type="%s">%s</entity><maxSample>%d</maxSample>%s<intervalId>20</intervalId><format>csv</format></querySpec>' % (typ, m, n, ''.join('<metricId><counterId>%s</counterId><instance></instance></metricId>' % i for i in ids)) for m in mos)
        out = {}
        for r in self.call('QueryPerf', self.sc['perfManager'], q) if mos else []:
            d = out[r.findtext('entity')] = {'_t': (r.findtext('sampleInfoCSV') or '').split(',')[1::2]}
            for v in r.findall('value'): d[ids.get(v.findtext('id/counterId'), '?')] = [float(z) for z in (v.findtext('value') or '').split(',') if z]
        return out


    def events(self, a, b, depth=0, stop=None, prog=None):
        """시각 a~b의 이벤트. 로그인 기록은 뺀다. 이벤트 수집기로 1,000건씩 끝까지 읽는다(QueryEvents는 1,000건에서 잘린다)."""
        z = lambda t: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(t))
        flt = '<filter><time><beginTime>%s</beginTime><endTime>%s</endTime></time></filter>' % (z(a), z(b)); r = []
        col = self.call('CreateCollectorForEvents', ('EventManager', 'EventManager'), flt).findtext('returnval')
        try:
            self.call('RewindCollector', ('EventHistoryCollector', col))
            while True:
                pg = list(self.call('ReadNextEvents', ('EventHistoryCollector', col), '<maxCount>1000</maxCount>')); r += pg; prog and prog(len(pg))
                if len(pg) < 1000 or stop and stop(): break
                if len(r) >= 100000: self.cut = getattr(self, 'cut', 0) + 1; break     # 비정상적으로 많으면 멈춘다(화면에 표시)
        finally:
            try: self.call('DestroyCollector', ('EventHistoryCollector', col))
            except Exception: pass
        o, X = [], '{http://www.w3.org/2001/XMLSchema-instance}type'
        for e in r:
            k = e.get(X) or ''; m = e.findtext('fullFormattedMessage') or ''
            if k in ('UserLoginSessionEvent', 'UserLogoutSessionEvent', 'SessionTerminatedEvent', 'AlarmActionTriggeredEvent', 'AlarmSnmpCompletedEvent') or not m: continue
            o.append({'t': (e.findtext('createdTime') or '')[:19], 'k': e.findtext('eventTypeId') or k, 'u': e.findtext('userName') or '', 'm': m, 'o': e.findtext('vm/name') or e.findtext('host/name') or e.findtext('computeResource/name') or '', 's': e.findtext('severity') or ''})
        return o


VMC = ('cpu.usage.average', 'cpu.ready.summation', 'mem.usage.average', 'net.received.average', 'net.transmitted.average', 'net.droppedRx.summation', 'net.droppedTx.summation', 'disk.maxTotalLatency.latest')
