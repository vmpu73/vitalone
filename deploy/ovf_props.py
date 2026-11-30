"""내보낸 OVF에 배포 속성을 넣고 OVA로 묶는다: ovf_props.py <폴더> <out.ova> <버전>"""
import glob, hashlib, os, re, sys, tarfile
d, out, ver = sys.argv[1:4]; f = glob.glob(d + '/**/*.ovf', recursive=True)[0]; s = open(f).read()
PR = [('ip', 'string', 'IP 주소/Prefix (예: 10.0.0.10/24, 비우면 DHCP)', '네트워크', 0), ('gateway', 'string', 'Gateway', '네트워크', 0), ('dns', 'string', 'DNS 서버(쉼표로 구분)', '네트워크', 0), ('ntp', 'string', 'NTP 서버(쉼표로 구분)', '네트워크', 0), ('hostname', 'string', '호스트 이름', '네트워크', 0), ('web_password', 'string', '웹 admin 암호(10자 이상)', '암호', 1), ('os_password', 'string', '콘솔 · SSH 계정 ntsadmin 암호(10자 이상, 콜론 제외)', '암호', 1)]
ps, cat = '', ''
for k, t, l, c, p in PR:
    if c != cat: ps += '<Category>%s</Category>\n' % c; cat = c
    ps += '<Property ovf:key="%s" ovf:type="%s"%s ovf:userConfigurable="true"><Label>%s</Label></Property>\n' % (k, t, ' ovf:password="true" ovf:qualifiers="MinLen(10)"' if p else ' ovf:value=""', l)
s = re.sub(r'<(\w+:)?ProductSection.*?</(\w+:)?ProductSection>', '', s, flags=re.S)
sec = '<ProductSection ovf:required="false"><Info>NSX Troubleshooter</Info><Product>NSX Troubleshooter</Product><Version>%s</Version>\n%s</ProductSection>\n' % (ver, ps)
m = re.search(r'<VirtualHardwareSection[^>]*>', s); tag = m.group(0)
s = s.replace(tag, re.sub(r'\s+ovf:transport="[^"]*"', '', tag)[:-1] + ' ovf:transport="com.vmware.guestInfo">', 1)
s = s.replace('</VirtualSystem>', sec + '</VirtualSystem>', 1); s = re.sub(r'<vmw:ExtraConfig[^>]*vmw:key="(guestinfo|nvram|migrate)[^>]*/>\s*', '', s); s = re.sub(r'<File ovf:href="[^"]*\.nvram"[^>]*/>\s*', '', s)
s = s.replace('nts-build', 'nsx-troubleshooter') if 'nts-build-disk' in s else s
for p in glob.glob(os.path.dirname(f) + '/nts-build*.vmdk'): os.rename(p, p.replace('nts-build-', 'nsx-troubleshooter-'))
nv = re.search(r'<File[^>]*nvram', s); assert not nv; os.remove(f); f = os.path.dirname(f) + '/nsx-troubleshooter.ovf'; open(f, 'w').write(s)
fs = [f] + sorted(glob.glob(os.path.dirname(f) + '/*.vmdk')); h = lambda p: hashlib.file_digest(open(p, 'rb'), 'sha256').hexdigest()
mf = re.sub(r'\.ovf$', '.mf', f); open(mf, 'w').write(''.join('SHA256(%s)= %s\n' % (os.path.basename(p), h(p)) for p in fs))
with tarfile.open(out, 'w', format=tarfile.USTAR_FORMAT) as t:
    for p in [f, mf] + fs[1:]:
        i = t.gettarinfo(p, os.path.basename(p)); i.uid = i.gid = 0; i.uname = i.gname = ''; i.mode = 0o644; t.addfile(i, open(p, 'rb'))
open(out + '.sha256', 'w').write('%s  %s\n' % (h(out), os.path.basename(out))); print(out, os.path.getsize(out) >> 20, 'MB')
