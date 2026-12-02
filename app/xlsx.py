"""외부 라이브러리 없이 .xlsx 만들기(어플라이언스는 인터넷이 없을 수 있다).
시트마다 머리글 굵게 · 첫 줄 고정 · 필터, 열 폭은 내용에 맞춤, 숫자는 숫자로 넣는다."""
import datetime, io, re, zipfile
from xml.sax.saxutils import escape

_BAD = re.compile('[\x00-\x08\x0b\x0c\x0e-\x1f]')
_DT = re.compile(r'^(\d{4})-(\d\d)-(\d\d)[ T](\d\d):(\d\d)(?::(\d\d)(?:\.(\d{1,6}))?)?$')
_E0 = datetime.datetime(1899, 12, 30)


def _serial(m):
    """'2026-12-03 10:00:05' → 엑셀 날짜 숫자(표시는 서식으로). 엑셀이 날짜로 정렬 · 계산 · 차트에 쓴다"""
    try:
        d = datetime.datetime(*[int(x) for x in m.groups()[:5]], int(m.group(6) or 0), int((m.group(7) or '0').ljust(6, '0')))
    except ValueError: return None
    return (d - _E0).total_seconds() / 86400


def _col(n):
    s = ''
    while n:
        n, r = divmod(n - 1, 26); s = chr(65 + r) + s
    return s


def _w(v):
    t = str(v)
    if _DT.match(t.strip()): return 20
    return sum(2 if ord(c) > 0x2e80 else 1 for c in t)


def _cell(ref, v, head=False):
    if isinstance(v, bool): v = 'Yes' if v else 'No'
    if isinstance(v, (int, float)) and not head and v == v and abs(v) != float('inf'):
        return '<c r="%s"><v>%s</v></c>' % (ref, repr(v) if isinstance(v, float) else v)
    if isinstance(v, str) and not head:
        m = _DT.match(v.strip())
        if m:
            n = _serial(m)
            if n is not None: return '<c r="%s" s="%d"><v>%r</v></c>' % (ref, 3 if m.group(7) else 2, n)
    t = escape(_BAD.sub('', '' if v is None else str(v)))
    return '<c r="%s" t="inlineStr"%s><is><t xml:space="preserve">%s</t></is></c>' % (ref, ' s="1"' if head else '', t)


def _sheet(head, rows):
    n = len(head); W = [min(60, max(8, _w(h) + 2)) for h in head]
    for r in rows[:2000]:
        for i, v in enumerate(r[:n]): W[i] = min(60, max(W[i], _w(v) + 2))
    x = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
         '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>',
         '<cols>' + ''.join('<col min="%d" max="%d" width="%d" customWidth="1"/>' % (i + 1, i + 1, w) for i, w in enumerate(W)) + '</cols><sheetData>']
    x.append('<row r="1">' + ''.join(_cell('%s1' % _col(i + 1), h, True) for i, h in enumerate(head)) + '</row>')
    for j, r in enumerate(rows, 2):
        x.append('<row r="%d">' % j + ''.join(_cell('%s%d' % (_col(i + 1), j), v) for i, v in enumerate(r[:n]) if v not in (None, '')) + '</row>')
    x.append('</sheetData>')
    if n: x.append('<autoFilter ref="A1:%s%d"/>' % (_col(n), max(1, len(rows) + 1)))
    x.append('</worksheet>'); return ''.join(x)


def book(sheets):
    """sheets: [(시트 이름, 머리글 목록, 행 목록), ...] → xlsx 바이트"""
    used, S = set(), []
    for name, head, rows in sheets:
        nm = re.sub(r'[\\/*?:\[\]]', '_', str(name))[:31] or 'Sheet'; b, k = nm, 2
        while nm.lower() in used: nm = ('%s_%d' % (b[:28], k)); k += 1
        used.add(nm.lower()); S.append((nm, head, rows))
    o = io.BytesIO()
    with zipfile.ZipFile(o, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('[Content_Types].xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' + ''.join('<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % (i + 1) for i in range(len(S))) + '</Types>')
        z.writestr('_rels/.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr('xl/workbook.xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' + ''.join('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (escape(n, {'"': '&quot;'}), i + 1, i + 1) for i, (n, _, _) in enumerate(S)) + '</sheets></workbook>')
        z.writestr('xl/_rels/workbook.xml.rels', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + ''.join('<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>' % (i + 1, i + 1) for i in range(len(S))) + '<Relationship Id="rId%d" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>' % (len(S) + 1))
        z.writestr('xl/styles.xml', '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><numFmts count="2"><numFmt numFmtId="164" formatCode="yyyy-mm-dd hh:mm:ss"/><numFmt numFmtId="165" formatCode="yyyy-mm-dd hh:mm:ss.000"/></numFmts><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><color rgb="FFFFFFFF"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF1B3A5C"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="4"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"><alignment horizontal="center" vertical="center" wrapText="1"/></xf><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="165" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>')
        for i, (_, head, rows) in enumerate(S): z.writestr('xl/worksheets/sheet%d.xml' % (i + 1), _sheet(head, rows))
    return o.getvalue()
