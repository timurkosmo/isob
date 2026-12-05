# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.db import models
from apps.tenancy.models import TenantModel


class TableList(TenantModel):
    class Kind(models.TextChoices):
        STATIC  = "static",  "Статический"
        DYNAMIC = "dynamic", "Динамический"

    name = models.CharField(max_length=200)
    kind = models.CharField(max_length=10, choices=Kind.choices, default=Kind.STATIC)
    description = models.TextField(blank=True)
    default_ttl_seconds = models.PositiveIntegerField(default=0)

    class Meta:
        unique_together = [("organization", "name")]


class ListEntry(models.Model):
    list = models.ForeignKey(TableList, on_delete=models.CASCADE, related_name="entries")
    value = models.CharField(max_length=500)
    added_by = models.CharField(max_length=100, blank=True)  # "rule:42" | "user:7"
    created_at = models.DateTimeField(auto_now_add=True)
    expires_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["list", "value"])]
