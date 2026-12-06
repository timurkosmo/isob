"""Унифицированные экспортёры в CSV и XLSX.
Используется во всех разделах где есть кнопка «Скачать».
"""
import csv
import io
from datetime import datetime

from django.http import StreamingHttpResponse, HttpResponse
from django.utils import timezone


class _Echo:
    def write(self, value):
        return value


def stream_csv(filename, headers, rows_iter):
    """Поточный CSV с BOM и кириллицей. rows_iter - генератор списков значений."""
    writer = csv.writer(_Echo(), delimiter=";")

    def gen():
        yield "\ufeff"
        yield writer.writerow(headers)
        for row in rows_iter:
            yield writer.writerow(row)

    response = StreamingHttpResponse(gen(), content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f"attachment; filename={filename}.csv"
    return response


def respond_xlsx(filename, sheet_title, headers, rows_iter):
    """XLSX через openpyxl. Для крупных выборок использует write_only режим."""
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment

    wb = Workbook(write_only=True)
    ws = wb.create_sheet(sheet_title[:30] or "Export")

    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", fgColor="1E293B")
    header_align = Alignment(horizontal="left", vertical="center")

    from openpyxl.cell import WriteOnlyCell
    header_row = []
    for h in headers:
        c = WriteOnlyCell(ws, value=h)
        c.font = header_font
        c.fill = header_fill
        c.alignment = header_align
        header_row.append(c)
    ws.append(header_row)

    for row in rows_iter:
        ws.append(row)

    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    response = HttpResponse(
        buf.read(),
        content_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    )
    response["Content-Disposition"] = f"attachment; filename={filename}.xlsx"
    return response


def dispatch_export(request, filename_base, sheet_title, headers, rows_iter):
    """По GET-параметру ?format=csv|xlsx выбирает формат. По умолчанию csv."""
    fmt = request.GET.get("format", "csv").lower()
    stamp = timezone.now().strftime("%Y%m%d_%H%M")
    filename = f"{filename_base}_{stamp}"
    if fmt == "xlsx":
        return respond_xlsx(filename, sheet_title, headers, rows_iter)
    return stream_csv(filename, headers, rows_iter)
