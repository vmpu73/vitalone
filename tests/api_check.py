import requests,urllib3,time,sys,io,zipfile;urllib3.disable_warnings();import os;N=os.environ;B=N['NTS_URL'];P=N['NTS_PW']      # 그 밖에 TEST_VM EDGE_NAME LIF VM_IP
def S(n,p):
    s=requests.Session();s.verify=False;s.headers['Origin']=B;r=s.post(B+'/api/login',json={'name':n,'pw':p});return s,r
a,r=S('admin',P);print('login',r.status_code);T=a.get(B+'/api/tree',timeout=200).json();X=[]
def w(x):X.append(x);[w(y) for y in x.get('children',[])]
[w(x) for k in('mgr','edges','hosts') for x in T[k]]
V=[x for x in X if x['kind']=='vnic' and x['vm']==N['TEST_VM']][0];E=[x for x in X if x['kind']=='edge' and x['name']==N['EDGE_NAME']][0];H=[x for x in X if x['kind']=='host'][0];LF=[x for x in X if x['kind']=='lif' and x['name']==N['LIF']][0]
for n,ro in(('v1','viewer'),('o1','operator')):print(n,a.post(B+'/api/users',json={'name':n,'pw':'Temp-pass-123','role':ro}).status_code)
v,_=S('v1','Temp-pass-123');o,_=S('o1','Temp-pass-123')
print('viewer: cap',v.post(B+'/api/cap',json={'points':[V['id']],'secs':2}).status_code,'conf',v.get(B+'/api/conf').status_code,'tep',v.post(B+'/api/tep',json={}).status_code,'audit',v.get(B+'/api/audit').status_code,'snap',v.get(B+'/api/snapshot?ids='+E['id']).status_code,'health',v.get(B+'/api/health',timeout=99).status_code)
print('oper: conf',o.get(B+'/api/conf').status_code,'users',o.get(B+'/api/users').status_code)
for e in('host 1.1.1.1; reboot','$(id)','-w /tmp/x','foo bar','`id`','host %s and tcp port 80'%N['VM_IP'],'%s and tcp'%N['VM_IP'],"' or 1"):
    r=o.post(B+'/api/cap',json={'points':[V['id']+'#pre'],'expr':e,'secs':1});print(repr(e),r.status_code,r.text[:110]);
    if r.status_code==200:time.sleep(7)
for b in({'points':[],'secs':1},{'points':['x'],'secs':1},{'points':[V['id']]*13,'secs':1},{'points':[V['id']],'secs':999},{'points':[E['id']],'secs':1}):r=o.post(B+'/api/cap',json=b);print(r.status_code,r.text[:90])
r=o.post(B+'/api/cap',json={'points':[LF['id'],V['id']],'secs':60});i=r.json()['id'];time.sleep(12);print('stop',o.post(B+'/api/cap/%s/stop'%i,json={}).status_code);t=time.time()
while o.get(B+'/api/cap/'+i).json()['state']=='running' and time.time()-t<40:time.sleep(1)
c=o.get(B+'/api/cap/'+i).json();print(round(time.time()-t,1),c['state'],[(p['state'],p['pkts'],p.get('note')) for p in c['points']])
print('zip',o.get(B+'/api/cap/%s/zip'%i).status_code,'pcap viewer',v.get(B+'/api/cap/%s/0.pcap'%i).status_code,'traversal',o.get(B+'/api/cap/..%2f..%2fapp.db/0.pcap').status_code,o.get(B+'/static/../app/server.py').status_code,o.get(B+'/static/%2e%2e/app/server.py').status_code)
t=time.time();r=o.get(B+'/api/snapshot?ids=%s,%s'%(E['id'],H['id']),timeout=300);z=zipfile.ZipFile(io.BytesIO(r.content));print('snapshot',r.status_code,round(time.time()-t,1),len(z.namelist()),[n for n in z.namelist() if b'\xec\xa1\xb0\xed\x9a\x8c \xec\x8b\xa4\xed\x8c\xa8' in z.read(n)])
print('lock',[S('v1','bad')[1].status_code for _ in range(5)],S('v1','Temp-pass-123')[1].text[:80])
print('pw',o.post(B+'/api/password',json={'old':'Temp-pass-123','new':'short'}).text[:90],o.post(B+'/api/password',json={'old':'Temp-pass-123','new':'Temp-pass-456'}).status_code,S('o1','Temp-pass-456')[1].status_code)
print('conf pw leak',[k for k,x in a.get(B+'/api/conf').json().items() if k.endswith('pw') and x]);print('audit',len(a.get(B+'/api/audit').json()));print(a.get(B+'/').headers.get('Content-Security-Policy'))
