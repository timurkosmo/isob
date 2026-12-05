# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.db import models
from apps.tenancy.models import TenantModel
from apps.assets.models import Asset
from apps.accounts.models import User


class Incident(TenantModel):
    class Status(models.TextChoices):
        ANALYSIS  = "analysis",  "Анализ"
        CONTAIN   = "contain",   "Сдерживание"
        ERADICATE = "eradicate", "Устранение"
        RECOVER   = "recover",   "Восстановление"
        CLOSED    = "closed",    "Закрыт"
        FALSE     = "false",     "Ложный"

    class Priority(models.TextChoices):
        P1 = "p1", "Критичный"
        P2 = "p2", "Высокий"
        P3 = "p3", "Средний"
        P4 = "p4", "Низкий"

    number = models.CharField(max_length=30)
    title = models.CharField(max_length=300)
    description = models.TextField(blank=True)
    category = models.CharField(max_length=50, blank=True)
    status = models.CharField(max_length=15, choices=Status.choices, default=Status.ANALYSIS)
    priority = models.CharField(max_length=5, choices=Priority.choices, default=Priority.P3)
    assignee = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    assets = models.ManyToManyField(Asset, blank=True, related_name="incidents")
    closed_at = models.DateTimeField(null=True, blank=True)
    close_reason = models.CharField(max_length=50, blank=True)
    close_comment = models.TextField(blank=True)
    ai_summary = models.JSONField(default=dict, blank=True)

    class Meta:
        unique_together = [("organization", "number")]


class TimelineEntry(TenantModel):
    class Kind(models.TextChoices):
        EVENT    = "event",    "Событие"
        ALERT    = "alert",    "Оповещение"
        COMMENT  = "comment",  "Комментарий"
        ACTION   = "action",   "Действие"
        AI       = "ai",       "ИИ"
        STATUS   = "status",   "Смена статуса"
        PRIORITY = "priority", "Смена приоритета"
        ASSIGN   = "assign",   "Назначение"
        LINK     = "link",     "Связывание"
        UNLINK   = "unlink",   "Отвязка"
        CLOSE    = "close",    "Закрытие"

    incident = models.ForeignKey(Incident, on_delete=models.CASCADE, related_name="timeline")
    kind = models.CharField(max_length=10, choices=Kind.choices)
    occurred_at = models.DateTimeField()
    author = models.ForeignKey(User, null=True, blank=True, on_delete=models.SET_NULL)
    payload = models.JSONField(default=dict)
