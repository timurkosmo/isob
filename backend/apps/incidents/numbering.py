# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Номер инцидента вида INC-2026-0042.

Берём максимальный номер за год, а не count(): после удаления
инцидента count() даёт уже занятый номер.
"""
from django.utils import timezone

from .models import Incident


def next_number(organization, now=None):
    now = now or timezone.now()
    prefix = f"INC-{now:%Y}-"
    last = (Incident.objects.for_org(organization)
            .filter(number__startswith=prefix)
            .order_by("-number")
            .values_list("number", flat=True)
            .first())
    n = int(last.rsplit("-", 1)[1]) + 1 if last else 1
    return f"{prefix}{n:04d}"
