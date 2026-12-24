"""Generate the synthetic openpyxl fixture for the spreadsheet crate.

Run with openpyxl 3.1.5 (the bundled runtime in this workspace):
    python generate_openpyxl_fixture.py tests/fixtures/openpyxl_workbook.xlsx

The workbook is synthetic; it contains no user data. It exercises multiple
visible sheets, text/number/date/datetime/boolean/empty values, number formats,
bold/fill/alignment, a workbook-scoped defined name, cross-sheet formulas,
unqualified formulas, quoted sheet names, and a non-first active sheet.
"""
import datetime
import sys
import zipfile

import openpyxl
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.workbook.defined_name import DefinedName


def main(path: str) -> None:
    wb = openpyxl.Workbook()
    summary = wb.active
    summary.title = "Summary"

    bold_fill = PatternFill("solid", fgColor="FFFFFF00")
    header_font = Font(bold=True, size=12)
    for coordinate, text in [
        ("A1", "Region"),
        ("B1", "Amount"),
        ("C1", "When"),
        ("D1", "Notes"),
    ]:
        cell = summary[coordinate]
        cell.value = text
        cell.font = header_font
        cell.fill = bold_fill
        cell.alignment = Alignment(horizontal="center", vertical="center", wrap_text=True)

    summary["A2"] = "North"
    summary["B2"] = 1234.5
    summary["B2"].number_format = "#,##0.00"
    summary["C2"] = datetime.date(2026, 12, 23)
    summary["C2"].number_format = "yyyy-mm-dd"
    summary["D2"] = "Caf\u00e9 & <tag> \u4e2d\u6587"
    summary["A3"] = "EmptyStyled"
    summary["D3"].fill = PatternFill("solid", fgColor="FFEEEEEE")
    summary["E1"] = 0.15
    summary["E1"].number_format = "0.00%"
    summary["F1"] = datetime.datetime(2026, 12, 23, 12, 30, 0)
    summary["F1"].number_format = "yyyy-mm-dd hh:mm:ss"
    summary["G1"] = True
    summary["D4"] = "  padded  "
    summary["A5"] = "=Rate*2"
    summary["B5"] = "='Data Set'!B2*2"
    summary["C5"] = "=SUM(B2:B3)"
    summary["D5"] = "='Lookup''s'!A1"

    data = wb.create_sheet("Data Set")
    data["A1"] = "Amount"
    data["B2"] = 10.5
    data["C2"] = "=Summary!B2+1"
    data["A3"] = "Keep"

    lookup = wb.create_sheet("Lookup's")
    lookup["A1"] = "x"
    lookup["B1"] = 3
    lookup["A2"] = "='Summary'!B2"

    wb.defined_names.add(DefinedName("Rate", attr_text="'Data Set'!$B$2"))
    wb.active = 1
    # Pin document timestamps so regenerating the fixture is reproducible.
    wb.properties.created = datetime.datetime(2026, 12, 23, 0, 0, 0)
    wb.properties.modified = datetime.datetime(2026, 12, 23, 0, 0, 0)
    wb.save(path)
    fix_zip_metadata(path)


def fix_zip_metadata(path: str) -> None:
    """Re-pack with fixed entry timestamps so regeneration is reproducible."""
    with zipfile.ZipFile(path) as source:
        entries = [(info.filename, source.read(info.filename)) for info in source.infolist()]
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as target:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=(2026, 12, 23, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            target.writestr(info, data)


if __name__ == "__main__":
    main(sys.argv[1])
