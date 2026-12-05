# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.db import models
from apps.tenancy.models import TenantModel
from apps.assets.models import Asset
from apps.rules.models import Rule


class Alert(TenantModel):
    class Severity(models.TextChoices):
        CRITICAL = "critical", "Критичное"
        HIGH     = "high",     "Высокое"
        MEDIUM   = "medium",   "Среднее"
        LOW      = "low",      "Низкое"

    class Status(models.TextChoices):
        NEW         = "new",         "Новое"
        IN_PROGRESS = "in_progress", "В работе"
        CONFIRMED   = "confirmed",   "Подтверждено"
        FALSE       = "false",       "Ложное"
        IN_INCIDENT = "in_incident", "В инциденте"

    rule = models.ForeignKey(Rule, null=True, on_delete=models.SET_NULL, related_name="alerts")
    asset = models.ForeignKey(Asset, null=True, on_delete=models.SET_NULL, related_name="alerts")
    severity = models.CharField(max_length=10, choices=Severity.choices)
    status = models.CharField(max_length=15, choices=Status.choices, default=Status.NEW)
    subject_ip = models.GenericIPAddressField(null=True, blank=True)
    subject_user = models.CharField(max_length=200, blank=True)
    evidence_count = models.PositiveIntegerField(default=1)
    source_kind = models.CharField(max_length=20, default="rule")  # rule | model
    note = models.TextField(blank=True)
