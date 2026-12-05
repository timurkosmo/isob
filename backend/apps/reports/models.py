# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.db import models
from apps.tenancy.models import TenantModel


class Report(TenantModel):
    class Status(models.TextChoices):
        QUEUED = "queued", "В очереди"
        RUN    = "run",    "Формируется"
        DONE   = "done",   "Готов"
        FAIL   = "fail",   "Ошибка"

    class Template(models.TextChoices):
        INCIDENTS  = "incidents",  "Инциденты за период"
        DETECTION  = "detection",  "Качество обнаружения"
        SOURCES    = "sources",    "Состояние источников"
        ASSET      = "asset",      "Активность по активу"
        AI         = "ai",         "Работа ИИ"

    template = models.CharField(max_length=20, choices=Template.choices)
    params   = models.JSONField(default=dict, blank=True)
    period_from = models.DateTimeField(null=True, blank=True)
    period_to   = models.DateTimeField(null=True, blank=True)
    status = models.CharField(max_length=10, choices=Status.choices,
                              default=Status.QUEUED)
    file = models.FileField(upload_to="reports/", null=True, blank=True)
    author = models.ForeignKey("accounts.User", null=True, blank=True,
                               on_delete=models.SET_NULL)
    error = models.TextField(blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["organization", "-created_at"])]
        ordering = ["-created_at"]
