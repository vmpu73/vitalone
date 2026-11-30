"""캡처 중 앱을 강제 종료해도 Edge에 span이 남지 않는지 확인. 환경 변수: NTS_URL NTS_PW NTS_OS_PW EDGE_IP EDGE_NAME EDGE_ROOT_PW LIF(인터페이스 이름)"""
import os,paramiko,requests,time,urllib3
urllib3.disable_warnings();N=os.environ;B=N['NTS_URL']
def con(h,u,pw):
    t=paramiko.Transport((h,22));t.start_client(timeout=10)
    try:t.auth_password(u,pw,fallback=False)
    except paramiko.BadAuthenticationType:t.auth_interactive(u,lambda a,b,p:[pw]*len(p))
    return t
def run(t,c):
    ch=t.open_session(timeout=10);ch.settimeout(40);ch.set_combine_stderr(True);ch.exec_command(c);o=b''
    while True:
        d=ch.recv(65536)
        if not d:return o.decode(errors='replace')
        o+=d
def lg():
    s=requests.Session();s.verify=False;s.headers['Origin']=B;s.post(B+'/api/login',json={'name':'admin','pw':N['NTS_PW']});return s
s=lg();T=s.get(B+'/api/tree',timeout=200).json();E=[e for e in T['edges'] if e['name']==N['EDGE_NAME']][0];L=[x for r in E['children'] if r['kind']=='sr' for x in r['children'] if x['name']==N['LIF']][0]
e=con(N['EDGE_IP'],'root',N['EDGE_ROOT_PW']);sp=lambda:run(e,'ls /sys/class/net|grep span; pgrep -fa "tcpdump.*span"').split('\n')
v=con(B.split('//')[1].split(':')[0],'ntsadmin',N['NTS_OS_PW']);P=N['NTS_OS_PW']
print('전',sp());print(s.post(B+'/api/cap',json={'points':[L['id']],'secs':60}).text);time.sleep(9);print('캡처 중',sp())
print(run(v,'echo "%s" | sudo -S systemctl kill -s KILL nsx-troubleshooter 2>&1'%P).replace(P,'*'));time.sleep(1);print('강제 종료 직후',sp());time.sleep(25);print('재시작 25초 뒤',sp())
s=lg();c=s.get(B+'/api/cap').json()[0];print(c['state'],s.get(B+'/api/me').json());time.sleep(35);print('60초 뒤',sp())
