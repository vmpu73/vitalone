"""Form factor — VM에 할당된 CPU와 메모리로 정해지고, 크기마다 한도가 다르다."""
import os
F = {  # 이름: vCPU, 메모리GB, 호스트, VM, Edge, T1, 세그먼트, VS, vCenter, 동시 실시간, 동시 캡처, 캡처 지점, 동시 로그인, 기록 GB, 권장 디스크 GB
    'tiny': ('Tiny', 2, 4, 16, 500, 8, 50, 200, 200, 1, 6, 1, 6, 5, 2, 20),
    'small': ('Small', 4, 8, 64, 2000, 40, 300, 1000, 2000, 3, 12, 2, 12, 15, 5, 20),
    'medium': ('Medium', 8, 16, 256, 10000, 200, 1500, 5000, 8000, 6, 24, 3, 12, 30, 20, 60),
    'large': ('Large', 16, 32, 1000, 40000, 1000, 5000, 20000, 30000, 10, 40, 4, 12, 60, 60, 150)}
K = ('name', 'cpu', 'ram', 'hosts', 'vms', 'edges', 't1', 'segs', 'vs', 'vcs', 'live', 'caps', 'points', 'users', 'recgb', 'disk')
T = {'hosts': 'Hosts', 'vms': 'VM', 'edges': 'Edge', 't1': 'T1 gateways', 'segs': 'Segments', 'vs': 'Virtual Servers', 'vcs': 'vCenter'}


def detect():
    n = os.cpu_count() or 2
    try: g = int(next(l for l in open('/proc/meminfo') if l.startswith('MemTotal')).split()[1]) / 1048576
    except (OSError, StopIteration): g = 8
    k = os.environ.get('NT_FF')
    if k in F: return k
    return next((k for k in ('large', 'medium', 'small') if n >= F[k][1] and g >= F[k][2] * .85), 'tiny')


KEY = detect()
NSXS = {'tiny': 1, 'small': 2, 'medium': 4, 'large': 8}      # 크기마다 등록할 수 있는 NSX Manager(인스턴스) 수
L = dict(zip(K, F[KEY]), key=KEY, nsx=NSXS[KEY])
ALL = [dict(zip(K, v), key=k, nsx=NSXS[k]) for k, v in F.items()]


def check(c):
    """넘은 항목. 한도를 넘으면 알리고, 1.5배를 넘으면 동기화하지 않는다."""
    over = [(k, c[k], L[k]) for k in T if c.get(k, 0) > L[k]]; hard = [x for x in over if x[1] > 1.5 * x[2]]
    return over, hard


def say(o): return ', '.join('%s %s (limit %s)' % (T[k], format(n, ','), format(m, ',')) for k, n, m in o)
