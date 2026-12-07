# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.db import models
from apps.tenancy.models import TenantModel


class AssetGroup(TenantModel):
    """Группа активов. Может быть вложенной (parent)."""
    name = models.CharField(max_length=200)
    slug = models.SlugField(max_length=100)
    parent = models.ForeignKey("self", null=True, blank=True,
                               on_delete=models.SET_NULL,
                               related_name="children")
    description = models.TextField(blank=True)
    color = models.CharField(max_length=20, blank=True,
                             help_text="Tailwind-слово: emerald, blue, amber ...")

    class Meta:
        unique_together = [("organization", "slug")]
        ordering = ["name"]

    def __str__(self):
        return self.name


class Asset(TenantModel):
    class Kind(models.TextChoices):
        SERVICE   = "service",  "Веб-сервис"
        SITE      = "site",     "Сайт"
        PLATFORM  = "platform", "Платформа"
        HOST      = "host",     "Хост / Сервер"
        NETWORK   = "network",  "Сетевое устройство"
        WORKSTATION = "workstation", "Рабочая станция"
        PRINTER   = "printer",  "Принтер"
        DOMAIN    = "domain",   "Домен"
        ACCOUNT   = "account",  "Учётная запись"

    class Env(models.TextChoices):
        PROD  = "prod",  "Промышленная"
        STAGE = "stage", "Тестовая"
        DEV   = "dev",   "Разработка"
        SBOX  = "sbox",  "Песочница"

    class Status(models.TextChoices):
        CONFIRMED = "confirmed", "Подтверждён"
        OBSERVED  = "observed",  "Обнаружен"
        IGNORED   = "ignored",   "Игнор"
        # события интеграций отключённого актива не принимаются
        DISABLED  = "disabled",  "Отключён"

    name = models.CharField(max_length=200)
    kind = models.CharField(max_length=20, choices=Kind.choices, default=Kind.SERVICE)
    environment = models.CharField(max_length=10, choices=Env.choices, default=Env.PROD)
    criticality = models.PositiveSmallIntegerField(default=3)
    domains = models.JSONField(default=list, blank=True)
    ip_addresses = models.JSONField(default=list, blank=True)
    owner = models.CharField(max_length=200, blank=True)
    team = models.CharField(max_length=200, blank=True)
    tags = models.JSONField(default=list, blank=True)
    status = models.CharField(max_length=20, choices=Status.choices,
                              default=Status.CONFIRMED)
    description = models.TextField(blank=True)
    group = models.ForeignKey(AssetGroup, null=True, blank=True,
                              on_delete=models.SET_NULL, related_name="assets")

    class Meta:
        unique_together = [("organization", "name")]
        indexes = [models.Index(fields=["organization", "kind", "status"]),
                   models.Index(fields=["organization", "group"])]

    def __str__(self):
        return self.name

    @property
    def is_disabled(self):
        return self.status == self.Status.DISABLED
