"""Generate grid_edit_workbook.xlsx: an independent raw-OOXML grid-edit fixture.

It is built directly from OOXML text with the standard library (not with the
Setjoin writer) and is synthetic. It exercises row/column insert and delete
reference semantics: cross-sheet and qualified self references, ranges
(including absolute markers and qualified ranges), whole-row/column references
are covered by unit tests; here we cover literal/function-name safety, caches,
defined names, merged cells, column definitions and row attributes.

Run:
    python generate_grid_fixture.py tests/fixtures/grid_edit_workbook.xlsx
"""
import sys
import zipfile

MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PKG_REL = "http://schemas.openxmlformats.org/package/2006/relationships"
CT = "http://schemas.openxmlformats.org/package/2006/content-types"

TIMESTAMP = "2026-12-23T00:00:00Z"

content_types = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="{CT}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/worksheets/sheet2.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/><Override PartName="/xl/sharedStrings.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml"/></Types>'''

root_rels = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="{PKG_REL}"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'''

workbook = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<workbook xmlns="{MAIN}" xmlns:r="{REL}"><workbookPr/><bookViews><workbookView activeTab="0"/></bookViews><sheets><sheet name="Grid" sheetId="7" r:id="rId1"/><sheet name="Data" sheetId="11" r:id="rId2"/></sheets><definedNames><definedName name="Total">'Grid'!$B$2:$B$5</definedName><definedName name="Single">Grid!$B$3</definedName><definedName name="Answer">42</definedName><definedName name="Label">"Grid!A1"</definedName></definedNames><calcPr calcId="191029"/></workbook>'''

workbook_rels = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="{PKG_REL}"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/><Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet2.xml"/><Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/><Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings" Target="sharedStrings.xml"/></Relationships>'''

STRINGS = [
    "Item",
    "Qty",
    "Sum",
    "Note",
    "Alpha",
    "Beta",
    "Gamma",
    "Delta",
    "Gap",
    "Tail",
    "M1",
    "M2",
    "Block1",
    "Block2",
    "Solo",
]
assert len(set(STRINGS)) == len(STRINGS)
SI = {value: index for index, value in enumerate(STRINGS)}
shared = (
    f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    f'<sst xmlns="{MAIN}" count="{len(STRINGS)}" uniqueCount="{len(STRINGS)}">'
    + "".join(f"<si><t>{value}</t></si>" for value in STRINGS)
    + "</sst>"
)

styles = f'''<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<styleSheet xmlns="{MAIN}"><numFmts count="1"><numFmt numFmtId="164" formatCode="yyyy-mm-dd"/></numFmts><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b val="1"/></font></fonts><fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="164" fontId="0" fillId="0" borderId="0" xfId="0" applyNumberFormat="1"/><xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>'''


def s(value: str) -> str:
    return f'<c r="{value[0]}" t="s"><v>{SI[value[1]]}</v></c>'


def n(address: str, value: str) -> str:
    return f'<c r="{address}"><v>{value}</v></c>'


def f(address: str, formula: str, cached, kind: str = "n") -> str:
    """Formula cell with a cached result. kind: n=number, str=text."""
    attr = ' t="str"' if kind == "str" else ""
    return f'<c r="{address}"{attr}><f>{formula}</f><v>{cached}</v></c>'


grid_rows = [
    '<row r="1" ht="18" customHeight="1">'
    + '<c r="A1" s="2" t="s"><v>0</v></c>'
    + '<c r="B1" s="2" t="s"><v>1</v></c>'
    + '<c r="C1" s="2" t="s"><v>2</v></c>'
    + '<c r="D1" s="2" t="s"><v>3</v></c>'
    + f("E1", "SUM(B1:D1)", 0)
    + '<c r="F1" s="1"><v>46379</v></c>'
    + "</row>",
    '<row r="2">'
    + s(("A2", "Alpha"))
    + n("B2", "10")
    + f("C2", "SUM(B2:B5)", 40)
    + f("D2", '"A1:B2"', "A1:B2", kind="str")
    + f("E2", "LOG10(B2)", 1)
    + "</row>",
    '<row r="3">'
    + s(("A3", "Beta"))
    + n("B3", "20")
    + f("C3", "B2+B3", 30)
    + f("D3", "'Data'!B2*2", 14)
    + f("E3", 'IF(B3&gt;0,"A1","B2")', "A1", kind="str")
    + "</row>",
    '<row r="4">'
    + s(("A4", "Gamma"))
    + n("B4", "30")
    + f("C4", "SUM($B$2:$B$4)", 60)
    + f("D4", 'A2&amp;"!"', "Alpha!", kind="str")
    + f("E4", "$B$2+$B$4", 40)
    + "</row>",
    '<row r="5">'
    + s(("A5", "Delta"))
    + n("B5", "40")
    + f("C5", "$B$2+$B$4", 40)
    + f("D5", "SUM(B2:B4)", 60)
    + f("E5", "SUM(B1:D1)", 0)
    + "</row>",
    '<row r="6" hidden="1" ht="22" customHeight="1">'
    + s(("A6", "Gap"))
    + n("B6", "50")
    + f("C6", "SUM(B2:B5)", 100)
    + f("D6", '"x"&amp;A6', "xGap", kind="str")
    + "</row>",
    '<row r="7">'
    + s(("A7", "Tail"))
    + n("B7", "60")
    + f("C7", "B2*2", 20)
    + f("D7", "SUM(Grid!B2:B4)", 60)
    + f("E7", "B7", 60)
    + "</row>",
    '<row r="8">' + s(("A8", "M1")) + "</row>",
    '<row r="9">' + s(("A9", "M2")) + "</row>",
    '<row r="10">' + s(("A10", "Block1")) + "</row>",
    '<row r="11">' + s(("A11", "Block2")) + "</row>",
    '<row r="12">' + s(("A12", "Solo")) + "</row>",
]

sheet1 = (
    f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    f'<worksheet xmlns="{MAIN}"><dimension ref="A1:G12"/>'
    '<sheetViews><sheetView tabSelected="1" workbookViewId="0"><selection activeCell="A1" sqref="A1"/></sheetView></sheetViews>'
    '<sheetFormatPr defaultRowHeight="15"/>'
    '<cols><col min="2" max="4" width="12" customWidth="1"/><col min="6" max="6" width="20" customWidth="1"/></cols>'
    "<sheetData>" + "".join(grid_rows) + "</sheetData>"
    '<mergeCells count="4"><mergeCell ref="F2:G2"/><mergeCell ref="A8:A9"/><mergeCell ref="B10:C11"/><mergeCell ref="B12:C12"/></mergeCells>'
    '<pageMargins left="0.7" right="0.7" top="0.75" bottom="0.75" header="0.3" footer="0.3"/>'
    "</worksheet>"
)

data_rows = [
    '<row r="1">'
    + f("A1", "'Grid'!B2+Grid!B4", 40)
    + f("B1", "Total", 100)
    + f("C1", "SUM(Grid!B:B)", 210)
    + "</row>",
    '<row r="2">'
    + f("A2", "SUM(Grid!B$2:B$5)", 100)
    + f("B2", "Single", 20)
    + "</row>",
    '<row r="3">' + f("A3", "Grid!C2", 40) + f("B3", "Answer", 42) + "</row>",
    '<row r="4">'
    + f("A4", "'Grid'!B2", 10)
    + f("B4", "Label", "Grid!A1", kind="str")
    + "</row>",
    '<row r="5">' + f("A5", "42", 42) + "</row>",
    '<row r="6">' + f("A6", "A1+B1", 140) + "</row>",
]

sheet2 = (
    f'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
    f'<worksheet xmlns="{MAIN}"><dimension ref="A1:C6"/>'
    '<sheetViews><sheetView workbookViewId="0"/></sheetViews>'
    '<sheetFormatPr defaultRowHeight="15"/>'
    "<sheetData>" + "".join(data_rows) + "</sheetData>"
    '<pageMargins left="0.7" right="0.7" top="0.75" bottom="0.75" header="0.3" footer="0.3"/>'
    "</worksheet>"
)

entries = {
    "[Content_Types].xml": content_types,
    "_rels/.rels": root_rels,
    "xl/workbook.xml": workbook,
    "xl/_rels/workbook.xml.rels": workbook_rels,
    "xl/styles.xml": styles,
    "xl/sharedStrings.xml": shared,
    "xl/worksheets/sheet1.xml": sheet1,
    "xl/worksheets/sheet2.xml": sheet2,
}

FIXED_ZIP_TIME = (2026, 12, 23, 0, 0, 0)
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as archive:
    for name, text in entries.items():
        info = zipfile.ZipInfo(name, date_time=FIXED_ZIP_TIME)
        info.compress_type = zipfile.ZIP_DEFLATED
        info.external_attr = 0o644 << 16
        archive.writestr(info, text)
