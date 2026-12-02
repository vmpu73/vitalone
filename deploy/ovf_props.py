"""내보낸 OVF에 배포 속성을 넣고 OVA로 묶는다: ovf_props.py <폴더> <out.ova> <버전>"""
import glob, hashlib, os, re, sys, tarfile
d, out, ver = sys.argv[1:4]; f = glob.glob(d + '/**/*.ovf', recursive=True)[0]; s = open(f).read()
PR = [('ip', 'string', 'IP address/Prefix (e.g. 10.0.0.10/24, blank for DHCP)', 'Network', 0), ('gateway', 'string', 'Gateway', 'Network', 0), ('dns', 'string', 'DNS servers (comma separated)', 'Network', 0), ('ntp', 'string', 'NTP servers (comma separated)', 'Network', 0), ('hostname', 'string', 'Host name', 'Network', 0), ('web_password', 'string', 'Web admin password (10 or more characters)', 'Passwords', 1), ('os_password', 'string', 'Console and SSH (ntsadmin) password (10 or more characters, no colon)', 'Passwords', 1)]
ps, cat = '', ''
for k, t, l, c, p in PR:
    if c != cat: ps += '<Category>%s</Category>\n' % c; cat = c
    ps += '<Property ovf:key="%s" ovf:type="%s"%s ovf:userConfigurable="true"><Label>%s</Label></Property>\n' % (k, t, ' ovf:password="true" ovf:qualifiers="MinLen(10)"' if p else ' ovf:value=""', l)
s = re.sub(r'<(\w+:)?ProductSection.*?</(\w+:)?ProductSection>', '', s, flags=re.S)
sec = '<ProductSection ovf:required="false"><Info>VitalOne</Info><Product>VitalOne</Product><Version>%s</Version>\n%s</ProductSection>\n' % (ver, ps)
m = re.search(r'<VirtualHardwareSection[^>]*>', s); tag = m.group(0)
s = s.replace(tag, re.sub(r'\s+ovf:transport="[^"]*"', '', tag)[:-1] + ' ovf:transport="com.vmware.guestInfo">', 1)
# Form factor — 배포할 때 고르면 vCPU와 메모리가 정해진다
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'app')); import ff
it = re.findall(r'[ \t]*<Item>.*?</Item>\s*', s, re.S); cpu = next(x for x in it if '<rasd:ResourceType>3</rasd:ResourceType>' in x); mem = next(x for x in it if '<rasd:ResourceType>4</rasd:ResourceType>' in x)
for x, q in ((cpu, 1), (mem, 1024)):
    n = ''
    for z in ff.ALL:
        v = z['cpu'] if x is cpu else z['ram'] * 1024; y = x.replace('<Item>', '<Item ovf:configuration="%s">' % z['key'], 1); y = re.sub(r'(<rasd:VirtualQuantity>)\d+', r'\g<1>%d' % v, y); y = re.sub(r'(<rasd:ElementName>)[^<]*', r'\g<1>%s' % ('%d virtual CPU(s)' % v if x is cpu else '%dMB of memory' % v), y); n += y
    s = s.replace(x, n, 1)
s = re.sub(r'<vmw:CoresPerSocket[^>]*>\d+</vmw:CoresPerSocket>\s*', '', s)
dep = '<DeploymentOptionSection><Info>Form factor</Info>\n' + ''.join('<Configuration ovf:id="%s"%s><Label>%s (%d vCPU, %d GB)</Label><Description>Up to %s hosts, %s VMs, %d Edges, %d T1 gateways, %s segments, %s virtual servers, %d vCenters. %d concurrent live objects, %d GB of recordings. Recommended disk %d GB</Description></Configuration>\n' % (z['key'], ' ovf:default="true"' if z['key'] == 'small' else '', z['name'], z['cpu'], z['ram'], format(z['hosts'], ','), format(z['vms'], ','), z['edges'], z['t1'], format(z['segs'], ','), format(z['vs'], ','), z['vcs'], z['live'], z['recgb'], z['disk']) for z in ff.ALL) + '</DeploymentOptionSection>\n'
s = re.sub(r'(<VirtualSystem[ >])', lambda m: dep + m.group(1), s, count=1)
s = s.replace('</VirtualSystem>', sec + '</VirtualSystem>', 1); s = re.sub(r'<vmw:ExtraConfig[^>]*vmw:key="(guestinfo|nvram|migrate|pciBridge)[^>]*/>\s*', '', s); s = re.sub(r'<File ovf:href="[^"]*\.nvram"[^>]*/>\s*', '', s)
vm = os.path.basename(f)[:-4]  # 빌드 VM 이름(nts-build, nts-build-2338 등) — 결과 파일 이름은 vitalone
s = s.replace(vm, 'vitalone') if vm.startswith('nts-build') else s
for p in glob.glob(os.path.dirname(f) + '/%s-*.vmdk' % glob.escape(vm)): os.rename(p, os.path.join(os.path.dirname(p), 'vitalone' + os.path.basename(p)[len(vm):]))
for q in glob.glob(os.path.dirname(f) + '/*.vmdk'): s = re.sub(r'(<File ovf:href="%s"[^>]*ovf:size=")\d+' % re.escape(os.path.basename(q)), r'\g<1>%d' % os.path.getsize(q), s)  # 내보내기는 가상 디스크 크기를 적는다 — vSphere Client 진행률이 어긋난다
nv = re.search(r'<File[^>]*nvram', s); assert not nv; os.remove(f); f = os.path.dirname(f) + '/vitalone.ovf'; open(f, 'w').write(s)
fs = [f] + sorted(glob.glob(os.path.dirname(f) + '/*.vmdk')); h = lambda p: hashlib.file_digest(open(p, 'rb'), 'sha256').hexdigest()
mf = re.sub(r'\.ovf$', '.mf', f); open(mf, 'w').write(''.join('SHA256(%s)= %s\n' % (os.path.basename(p), h(p)) for p in fs))
with tarfile.open(out, 'w', format=tarfile.USTAR_FORMAT) as t:
    for p in [f, mf] + fs[1:]:
        i = t.gettarinfo(p, os.path.basename(p)); i.uid = i.gid = 0; i.uname = i.gname = ''; i.mode = 0o644; t.addfile(i, open(p, 'rb'))
open(out + '.sha256', 'w').write('%s  %s\n' % (h(out), os.path.basename(out))); print(out, os.path.getsize(out) >> 20, 'MB')
