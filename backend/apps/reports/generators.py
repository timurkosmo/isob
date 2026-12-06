# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Генераторы отчётов. В прототипе формируем CSV синхронно в момент создания.

Позже вынесем в отдельный воркер, поддержим PDF через reportlab/weasyprint.
"""
import csv
import io

from siem_core.exports import SafeWriter, safe_cell
from datetime import timedelta
from django.utils import timezone


def generate(report):
    """Возвращает (filename, bytes) для сохранения в report.file."""
    handler = HANDLERS.get(report.template, _not_implemented)
    return handler(report)


def _csv_writer():
    buf = io.StringIO()
    buf.write("\ufeff")  # BOM для Excel
    return buf, SafeWriter(csv.writer(buf, delimiter=";"))


def _incidents(report):
    from apps.incidents.models import Incident
    buf, w = _csv_writer()
    w.writerow(["Номер", "Название", "Статус", "Приоритет",
                "Категория", "Создан", "Закрыт"])
    qs = Incident.objects.for_org(report.organization)
    if report.period_from: qs = qs.filter(created_at__gte=report.period_from)
    if report.period_to:   qs = qs.filter(created_at__lte=report.period_to)
    for i in qs.order_by("-created_at"):
        w.writerow([i.number, i.title, i.get_status_display(),
                    i.get_priority_display(), i.category,
                    i.created_at.strftime("%d.%m.%Y %H:%M"),
                    i.closed_at.strftime("%d.%m.%Y %H:%M") if i.closed_at else ""])
    return f"incidents_{report.id}.csv", buf.getvalue().encode("utf-8")


def _detection(report):
    from apps.rules.models import Rule
    from apps.alerts.models import Alert
    buf, w = _csv_writer()
    w.writerow(["Правило", "Критичность", "Состояние",
                "Срабатываний", "Ложных", "Доля ложных, %"])
    qs = Rule.objects.for_org(report.organization)
    for r in qs.order_by("name"):
        alerts = Alert.objects.for_org(report.organization).filter(rule=r)
        if report.period_from: alerts = alerts.filter(created_at__gte=report.period_from)
        if report.period_to:   alerts = alerts.filter(created_at__lte=report.period_to)
        total = alerts.count()
        false = alerts.filter(status="false").count()
        pct = round(100.0 * false / total, 1) if total else 0
        w.writerow([r.name, r.get_severity_display(), r.get_state_display(),
                    total, false, pct])
    return f"detection_{report.id}.csv", buf.getvalue().encode("utf-8")


def _sources(report):
    from apps.integrations.models import Integration
    buf, w = _csv_writer()
    w.writerow(["Интеграция", "Источник", "Актив", "Транспорт", "Состояние",
                "EPS", "Ошибки разбора", "Последнее событие"])
    qs = (Integration.objects.for_org(report.organization)
          .select_related("source", "asset").order_by("name"))
    for i in qs:
        w.writerow([i.name, i.source.name, i.asset.name,
                    i.get_transport_display(), i.get_state_display(),
                    i.eps, i.parse_error_rate,
                    i.last_event_at.strftime("%d.%m.%Y %H:%M") if i.last_event_at else ""])
    return f"sources_{report.id}.csv", buf.getvalue().encode("utf-8")


def _asset(report):
    from apps.assets.models import Asset
    buf, w = _csv_writer()
    w.writerow(["Актив", "Тип", "Окружение", "Критичность",
                "Владелец", "Статус"])
    for a in Asset.objects.for_org(report.organization).order_by("name"):
        w.writerow([a.name, a.get_kind_display(), a.get_environment_display(),
                    a.criticality, a.owner, a.get_status_display()])
    return f"assets_{report.id}.csv", buf.getvalue().encode("utf-8")


def _ai(report):
    from apps.ai.models import AIJob
    buf, w = _csv_writer()
    w.writerow(["Создано", "Тип", "Объект", "Статус", "Длительность, мс"])
    qs = AIJob.objects.for_org(report.organization)
    if report.period_from: qs = qs.filter(created_at__gte=report.period_from)
    if report.period_to:   qs = qs.filter(created_at__lte=report.period_to)
    for j in qs.order_by("-created_at"):
        w.writerow([j.created_at.strftime("%d.%m.%Y %H:%M"),
                    j.type,
                    f"{j.object_type}#{j.object_id}",
                    j.get_status_display(),
                    j.duration_ms])
    return f"ai_{report.id}.csv", buf.getvalue().encode("utf-8")


def _not_implemented(report):
    raise NotImplementedError(f"Шаблон {report.template} ещё не реализован")


HANDLERS = {
    "incidents": _incidents,
    "detection": _detection,
    "sources":   _sources,
    "asset":     _asset,
    "ai":        _ai,
}



# ========== XLSX ==========

def _xlsx_writer():
    from openpyxl import Workbook
    from openpyxl.styles import Font, PatternFill, Alignment
    wb = Workbook()
    ws = wb.active
    header_font = Font(bold=True, color="FFFFFF")
    header_fill = PatternFill("solid", fgColor="1E293B")
    return wb, ws, header_font, header_fill, Alignment(horizontal="left")


def _xlsx_save(wb, filename):
    import io
    buf = io.BytesIO()
    wb.save(buf)
    return filename, buf.getvalue()


def _incidents_xlsx(report):
    from apps.incidents.models import Incident
    wb, ws, hf, fill, align = _xlsx_writer()
    ws.title = "Инциденты"
    headers = ["Номер", "Название", "Статус", "Приоритет",
               "Категория", "Создан", "Закрыт"]
    for i, h in enumerate(headers, 1):
        c = ws.cell(row=1, column=i, value=h)
        c.font = hf; c.fill = fill; c.alignment = align
    qs = Incident.objects.for_org(report.organization)
    if report.period_from: qs = qs.filter(created_at__gte=report.period_from)
    if report.period_to:   qs = qs.filter(created_at__lte=report.period_to)
    for row_i, i in enumerate(qs.order_by("-created_at"), 2):
        ws.cell(row=row_i, column=1, value=i.number)
        ws.cell(row=row_i, column=2, value=safe_cell(i.title))
        ws.cell(row=row_i, column=3, value=i.get_status_display())
        ws.cell(row=row_i, column=4, value=i.get_priority_display())
        ws.cell(row=row_i, column=5, value=safe_cell(i.category))
        ws.cell(row=row_i, column=6, value=i.created_at.strftime("%d.%m.%Y %H:%M"))
        ws.cell(row=row_i, column=7, value=i.closed_at.strftime("%d.%m.%Y %H:%M") if i.closed_at else "")
    for col_letter in "ABCDEFG":
        ws.column_dimensions[col_letter].width = 22
    return _xlsx_save(wb, f"incidents_{report.id}.xlsx")


def generate_xlsx(report):
    handler = HANDLERS_XLSX.get(report.template, _not_implemented)
    return handler(report)


HANDLERS_XLSX = {
    "incidents": _incidents_xlsx,
    # Остальные шаблоны пока отдадим в CSV-формате через base-генератор
}
