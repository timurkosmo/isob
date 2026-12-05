# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Интеграции: подключение актива к источнику. Уникальный токен на интеграцию."""
import secrets
from django.db import models
from apps.tenancy.models import TenantModel
from apps.assets.models import Asset
from apps.sources.models import Source



import secrets

def _gen_token():
    return secrets.token_urlsafe(32)

class Integration(TenantModel):
    class Transport(models.TextChoices):
        HTTP   = "http_ingest", "HTTP ingest"
        SYSLOG = "syslog",      "Syslog"
        AGENT  = "agent",       "Агент"
        FILE   = "file",        "Файл"

    class State(models.TextChoices):
        OK      = "ok",      "В порядке"
        DELAY   = "delay",   "Задержка"
        NODATA  = "no_data", "Нет данных"
        ERROR   = "error",   "Ошибки разбора"

    name = models.CharField(max_length=200)
    asset = models.ForeignKey(Asset, on_delete=models.CASCADE,
                              related_name="integrations")
    source = models.ForeignKey(Source, on_delete=models.PROTECT,
                               related_name="integrations")
    transport = models.CharField(max_length=20, choices=Transport.choices,
                                 default=Transport.HTTP)
    token = models.CharField(max_length=64, blank=True, default=_gen_token)
    state = models.CharField(max_length=10, choices=State.choices,
                             default=State.OK)
    last_event_at = models.DateTimeField(null=True, blank=True)
    eps = models.FloatField(default=0)
    parse_error_rate = models.FloatField(default=0)
    enabled = models.BooleanField(default=True)

    class Meta:
        unique_together = [("organization", "name")]
        ordering = ["name"]

    def save(self, *args, **kwargs):
        if not self.token:
            self.token = secrets.token_urlsafe(32)
        super().save(*args, **kwargs)

    def __str__(self):
        return self.name
