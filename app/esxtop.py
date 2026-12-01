"""esxtop 실시간. 호스트의 python3가 필요한 열만 골라 JSON 한 줄씩 흘려보낸다(호스트에 파일을 남기지 않음)."""
import json, shlex, threading, time
REMOTE = r'''
import sys,csv,re,json
W={"Group Cpu":"% Used,% Run,% Ready,% CoStop,% Wait,% VmWait,% Max Limited,% Swap Wait,% System,% Overlap,Members","Vcpu":"% Used,% Run,% Ready,% CoStop,% VmWait,% Max Limited,% Swap Wait","Group Memory":"Memory Size MBytes,Memory Consumed Size MBytes,Touched MBytes,Swapped MBytes,Swap Read MBytes/sec,Swap Written MBytes/sec,Memctl MBytes,Compressed Memory MBytes","Memory":"","Physical Cpu Load":"","Physical Cpu":"% Util Time,% Processor Time","Physical Disk Adapter":"","Physical Disk SCSI Device":"Queued Commands,Active Commands,Commands/sec,Reads/sec,Writes/sec,MBytes Read/sec,MBytes Written/sec,Average Driver MilliSec/Command,Average Kernel MilliSec/Command,Average Guest MilliSec/Command,Average Queue MilliSec/Command","Physical Disk NFS Volume":"","Virtual Disk":"","Network Port":"","Power":"","Numa Node":"% Util Time"}
W={k:set(v.split(",")) if v else None for k,v in W.items()}
P=re.compile(r"\\\\[^\\]+\\([^(\\]+?)(?:\((.*)\))?\\(.*)$")
sel=None
csv.field_size_limit(1<<24)
for row in csv.reader(sys.stdin):
    if sel is None or (row and row[0].startswith("(PDH")):
        c=[(i,)+m.groups() for i,m in ((i,P.match(x)) for i,x in enumerate(row)) if m]
        vm={b for i,a,b,d in c if a=="Group Cpu" and d=="% VmWait"}
        n={b.split(":",1)[1] for b in vm}
        def ok(a,b,d):
            if a not in W or (W[a] and d not in W[a]): return False
            if a=="Group Cpu": return b in vm
            if a=="Vcpu": return len(b.split(":"))>3 and b.split(":")[1] in n and "vmx-vcpu" in b
            if a=="Group Memory": return b in vm
            if a=="Network Port": return not b.split(":",2)[-1].startswith("Shadow")
            return True
        sel=[x for x in c if ok(*x[1:])]
        continue
    o={}
    for i,a,b,d in sel:
        if i<len(row) and row[i]!="":
            try: v=float(row[i])
            except ValueError: continue
            o.setdefault(a,{}).setdefault(b or "",{})[d]=v
    sys.stdout.write(json.dumps(o)+"\n"); sys.stdout.flush()
'''


class Esxtop:
    def __init__(self, ssh, jobs=None, who=''): self.ssh, self.last, self.err, self.stop, self.ch, self.jobs, self.who, self.tag = ssh, None, '', False, None, jobs, who, None; self.cond = threading.Condition(); threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        try:
            self.ch = self.ssh.transport().open_session(timeout=10); self.ch.settimeout(5)
            # 화면을 닫으면 채널이 끊겨 끝나고, 혹시 남아도 1시간 뒤 스스로 끝난다
            cmd = 'timeout -t 3600 -s INT esxtop -b -d 2 -n 100000 2>/dev/null | python3 -u -c ' + shlex.quote(REMOTE)
            if self.jobs: self.tag = self.jobs.begin(self.ssh.host, 'host', 'esxtop', 3630, self.who); cmd = self.jobs.wrap('host', self.tag, cmd)
            self.ch.exec_command(cmd); buf, quiet = b'', time.time()
            while not self.stop:
                try: d = self.ch.recv(65536)
                except TimeoutError:
                    if time.time() - quiet > 30: raise RuntimeError('No esxtop output for 30 seconds')
                    continue
                if not d:
                    e = b''
                    while self.ch.recv_stderr_ready(): e += self.ch.recv_stderr(4096)
                    raise RuntimeError('esxtop ended ' + e.decode(errors='replace')[-200:])
                quiet = time.time(); buf += d
                if len(buf) > 16 << 20: raise RuntimeError('esxtop output is too large')
                while b'\n' in buf:
                    l, buf = buf.split(b'\n', 1)
                    with self.cond: self.last = (time.time(), shape(json.loads(l))); self.cond.notify_all()
        except Exception as e:
            self.err = str(e) or type(e).__name__
        finally:
            if self.ch: self.ch.close()
            if self.tag:
                try: self.jobs.end(self.tag, self.ssh)
                except Exception: pass
            self.ssh.close()
            self.stop = True
            with self.cond: self.cond.notify_all()

    def next(self, t, wait=20):
        with self.cond:
            self.cond.wait_for(lambda: self.stop or (self.last and self.last[0] > t), wait)
            if self.stop: raise RuntimeError(self.err or 'esxtop stopped')
            if not self.last or self.last[0] <= t: raise RuntimeError('Waiting for esxtop values')
            return self.last


def shape(o):
    g = lambda k: o.get(k, {}); r = lambda v, n=2: round(v, n); cpu = {k: v.get('% Util Time', 0) for k, v in g('Physical Cpu').items() if k.isdigit()}; m = g('Memory').get('', {}); ld = g('Physical Cpu Load').get('', {})
    vm, vc = {}, {}
    for k, v in g('Vcpu').items():
        f = k.split(':'); vc.setdefault(f[0], []).append({'vcpu': next((x for x in f if 'vmx-vcpu' in x), f[-1]), 'used': v.get('% Used', 0), 'run': v.get('% Run', 0), 'rdy': v.get('% Ready', 0), 'cstp': v.get('% CoStop', 0), 'mlmtd': v.get('% Max Limited', 0), 'swpwt': v.get('% Swap Wait', 0)})
    for k, v in g('Group Cpu').items():
        gid, name = k.split(':', 1); x = g('Group Memory').get(k, {}); n = vc.get(gid, []); k1 = max(1, len(n))
        vm[k] = {'name': name, 'vcpu': len(n), 'used': v.get('% Used', 0), 'run': v.get('% Run', 0), 'rdy': v.get('% Ready', 0), 'rdy1': r(sum(z['rdy'] for z in n) / k1), 'rdymax': max([z['rdy'] for z in n] or [0]), 'cstp': v.get('% CoStop', 0), 'mlmtd': v.get('% Max Limited', 0), 'swpwt': v.get('% Swap Wait', 0), 'sys': v.get('% System', 0),
                 'mem': x.get('Memory Size MBytes', 0), 'cons': x.get('Memory Consumed Size MBytes', 0), 'touch': x.get('Touched MBytes', 0), 'swap': x.get('Swapped MBytes', 0), 'swr': x.get('Swap Read MBytes/sec', 0), 'balloon': x.get('Memctl MBytes', 0), 'zip': x.get('Compressed Memory MBytes', 0), 'vcpus': n}
    net = []
    for k, v in g('Network Port').items():
        f = k.split(':', 2)
        if len(f) < 3: continue
        net.append({'sw': f[0], 'port': f[1], 'name': f[2], 'txpps': v.get('Packets Transmitted/sec', 0), 'txm': v.get('MBits Transmitted/sec', 0), 'rxpps': v.get('Packets Received/sec', 0), 'rxm': v.get('MBits Received/sec', 0), 'txd': v.get('% Outbound Packets Dropped', 0), 'rxd': v.get('% Received Packets Dropped', 0), 'txsz': v.get('Average Packet Size  Transmitted (Bytes)', 0), 'rxsz': v.get('Average Packet Size  Received (Bytes)', 0)})
    def disk(k): return [{'name': n, 'cmds': v.get('Commands/sec', 0), 'rd': v.get('Reads/sec', 0), 'wr': v.get('Writes/sec', 0), 'rmb': v.get('MBytes Read/sec', 0), 'wmb': v.get('MBytes Written/sec', 0), 'davg': v.get('Average Driver MilliSec/Command', 0), 'kavg': v.get('Average Kernel MilliSec/Command', 0), 'gavg': v.get('Average Guest MilliSec/Command', 0), 'qavg': v.get('Average Queue MilliSec/Command', 0), 'actv': v.get('Active Commands', 0), 'qued': v.get('Queued Commands', 0)} for n, v in g(k).items()]
    vd = [{'name': n, 'rd': v.get('Reads/sec', 0), 'wr': v.get('Writes/sec', 0), 'rmb': v.get('MBytes Read/sec', 0), 'wmb': v.get('MBytes Written/sec', 0), 'latr': v.get('Average MilliSec/Read', 0), 'latw': v.get('Average MilliSec/Write', 0)} for n, v in g('Virtual Disk').items()]
    tot = m.get('Machine MBytes', 0)
    return {'cpu': {'cores': cpu, 'avg': r(sum(cpu.values()) / max(1, len(cpu))), 'max': max(cpu.values() or [0]), 'load1': ld.get('Cpu Load (1 Minute Avg)', 0)}, 'mem': {'total': tot, 'free': m.get('Free MBytes', 0), 'used': r(100 * (1 - m.get('Free MBytes', 0) / tot)) if tot else 0, 'state': int(m.get('Kernel State', 0)), 'swap': m.get('Swap Used MBytes', 0), 'balloon': m.get('Memctl Current MBytes', 0), 'zip': m.get('Total Compressed MBytes', 0), 'over': m.get('Memory Overcommit (1 Minute Avg)', 0)},
            'numa': {k: v.get('% Util Time', 0) for k, v in g('Numa Node').items() if k.isdigit()}, 'vm': list(vm.values()), 'net': net, 'adapter': disk('Physical Disk Adapter'), 'device': disk('Physical Disk SCSI Device'), 'nfs': disk('Physical Disk NFS Volume'), 'vdisk': vd}
