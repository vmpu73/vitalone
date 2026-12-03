"""야간 수정 회귀: View live · Stop reading · 개체 주소/뒤로 · 실행 중인 작업 링크 · 중지 확인 · 삭제 확인"""
from playwright.sync_api import sync_playwright
B='https://127.0.0.1:18444';P=lambda ok,m:print('PASS' if ok else 'FAIL',m,flush=True)
with sync_playwright() as p:
    g=p.chromium.launch().new_context(ignore_https_errors=True,viewport={'width':1600,'height':1000}).new_page();E=[];g.on('pageerror',lambda e:E.append(str(e)[:200]));g.set_default_timeout(60000)
    g.goto(B);g.wait_for_selector('.login');g.fill('input[autocomplete=username]','admin');g.fill('input[type=password]','devpassword1');g.click('.login button.p');g.wait_for_selector('.tabsx');g.wait_for_timeout(2500)
    # Edge Cores View live
    g.evaluate("coreSel=[tree.edges[0].id];go('core')");g.wait_for_timeout(1500);g.locator('main button.p',has_text='View live').first.click();g.wait_for_timeout(6000)
    P(g.evaluate("!!halt") and g.locator('.gate').count()==0,'Edge Cores View live starts reading')
    g.locator('main button:text-is("Stop reading")').first.click();g.wait_for_timeout(2000);P(g.evaluate("page")=='core' and not g.evaluate("!!halt"),'Stop reading ends the live view')
    # ESX Live
    h=g.evaluate("(tree.hosts.find(h=>!h.nossh&&!h.error&&!h.nonsx)||{}).id")
    if h:
        g.evaluate("go('esx')");g.wait_for_timeout(2500);g.locator('main tr:has(button:text-is(\"View live\")) button:text-is(\"View live\")').first.click();g.wait_for_timeout(6000);P(g.evaluate("!!halt") or g.evaluate("page")=='esx' and g.locator('.gate').count()==0,'ESX Live View live starts reading')
        g.locator('main button:text-is("Stop reading")').first.click();g.wait_for_timeout(2500);P(g.evaluate("api('/api/activity').then(a=>a.live.filter(l=>l.id.startsWith('live:top:')).length)")==0,'ESX Live Stop reading ends esxtop on the server')
    else: print('no SSH host available for ESX test')
    # Object Browser selection → URL, Back
    g.evaluate("goObj(tree.edges[0].id,'live')");g.wait_for_timeout(2000)
    u1=g.url;g.locator('aside .vt .n[data-id^="edge:"]').nth(1).click();g.wait_for_timeout(2500);u2=g.url
    P(u1!=u2 and '#obj/' in u2,'selecting another object changes the address: %s'%u2[-60:])
    g.locator('main .tabs button').nth(1).click();g.wait_for_timeout(1500);u3=g.url;P(u3!=u2,'changing tab updates the address: %s'%u3[-30:])
    g.go_back();g.wait_for_timeout(2500);P(g.evaluate("sel&&sel.id")==g.evaluate("tree.edges[0].id"),'Back returns to the previous object')
    lb=g.evaluate("(Object.values(idx).find(x=>x.kind==='lb')||{}).id")
    print('lb label:',g.evaluate("fname(idx[%r])"%lb) if lb else None)
    e0=g.evaluate("tree.edges[0].id")
    g.evaluate("goObj(%r,'live')"%e0);g.wait_for_timeout(2000)
    if g.locator('.gate button.p').count(): g.locator('.gate button.p').first.click()
    g.wait_for_timeout(5000);print('halt',g.evaluate('!!halt'))
    g.evaluate("go('act')");g.wait_for_timeout(3000)
    a=g.locator('main tr:has(input[data-k]) a');P(a.count()>=1,'Running Tasks row has a link (%d)'%a.count())
    a.first.click();g.wait_for_timeout(2500);P(g.evaluate("page")=='obj' and g.evaluate("sel&&sel.id")==e0,'link opens the live object')
    g.evaluate("go('act')");g.wait_for_timeout(2500)
    g.locator('main input[data-k]').first.check();g.locator('main button:text-is("Stop selected")').click();g.wait_for_timeout(800)
    P(g.locator('dialog.dlg h2:text-is("Stop selected")').count()==1,'Stop selected asks first')
    g.locator('dialog.dlg button.p').click();g.wait_for_timeout(2500);P(g.locator('main input[data-k]').count()==0,'item stopped after confirm')
    g.evaluate("goObj(%r,'live')"%e0);g.wait_for_timeout(2000);t=g.inner_text('main');P('Stopped in Running Tasks' in t and 'Reconnecting' not in t,'stopped live view says it was stopped')
    g.wait_for_timeout(5000);n=g.evaluate("api('/api/activity').then(a=>a.live.length)");P(n==0,'stopped view does not reconnect (%s)'%n)
    # alert rule delete confirm
    g.evaluate("api('/api/alerts',{add:[{obj:%r,name:'t',metric:'CPU %%',op:'>',val:99,hold:0}]}).catch(()=>0)"%e0);g.wait_for_timeout(800)
    g.evaluate("go('alerts')");g.wait_for_timeout(2000)
    d=g.locator('main button:text-is("Delete")')
    if d.count():
        d.first.click();g.wait_for_timeout(600);P(g.locator('dialog.dlg h2:text-is("Delete alert rule")').count()==1,'alert rule delete asks first');g.locator('dialog.dlg button.p').click();g.wait_for_timeout(1500)
    else: print('no alert rule created (api shape)')
    P(not E,'no JS errors %s'%E[:2])
