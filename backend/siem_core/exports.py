# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Экспорт в CSV и XLSX для всех разделов с кнопкой «Скачать».

Все строковые ячейки проходят через safe_cell: значения из событий
(URL, User-Agent, логин) контролирует атакующий, и строка вида
=HYPERLINK(...) иначе выполнится как формула в Excel у аналитика.
"""
import csv
import io

from django.http import HttpResponse, StreamingHttpResponse
from django.utils import timezone

_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def safe_cell(value):
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return value


class SafeWriter:
    """Обёртка над csv.writer с экранированием ячеек."""
    def __init__(self, writer):
        self._w = writer

    def writerow(self, row):
        return self._w.writerow([safe_cell(v) for v in row])


class _Echo:
    def write(self, value):
        return value


def stream_csv(filename, headers, rows_iter):
    """Поточный CSV с BOM (иначе Excel портит кириллицу), разделитель ';'."""
    writer = SafeWriter(csv.writer(_Echo(), delimiter=";"))

    def gen():
        yield "\ufeff"
        yield writer.writerow(headers)
        for row in rows_iter:
            yield writer.writerow(row)

    response = StreamingHttpResponse(gen(), content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f"attachment; filename={filename}.csv"
    return response


def respond_xlsx(filename, sheet_title, headers, rows_iter):
    """XLSX через openpyxl в write-only режиме."""
    from openpyxl import Workbook
    from openpyxl.cell import WriteOnlyCell
    from openpyxl.styles import Alignment, Font, PatternFill

    wb = Workbook(write_only=True)
    ws = wb.create_sheet(sheet_title[:30] or "Export")

    header_row = []
    for h in headers:
        c = WriteOnlyCell(ws, value=h)
        c.font = Font(bold=True, color="FFFFFF")
        c.fill = PatternFill("solid", fgColor="1E293B")
        c.alignment = Alignment(horizontal="left", vertical="center")
        header_row.append(c)
    ws.append(header_row)

    for row in rows_iter:
        ws.append([safe_cell(v) for v in row])

    buf = io.BytesIO()
    wb.save(buf)
    response = HttpResponse(
        buf.getvalue(),
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    response["Content-Disposition"] = f"attachment; filename={filename}.xlsx"
    return response


def dispatch_export(request, filename_base, sheet_title, headers, rows_iter):
    """Формат по ?format=csv|xlsx, по умолчанию csv."""
    filename = f"{filename_base}_{timezone.now():%Y%m%d_%H%M}"
    if request.GET.get("format", "csv").lower() == "xlsx":
        return respond_xlsx(filename, sheet_title, headers, rows_iter)
    return stream_csv(filename, headers, rows_iter)
