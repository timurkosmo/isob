# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Базы сигнатур атак. Загружаются из открытых источников:
SigmaHQ, OWASP ModSecurity Core Rule Set.

Каждая загрузка создаёт SignatureImport. Импортированные правила
попадают в apps.rules.Rule с меткой автора и источника.
"""
from django.db import models
from apps.rules.models import Rule
from apps.tenancy.models import TenantModel


class SignatureFeed(models.Model):
    """Источник сигнатур. Описан один раз в фикстурах,
    пользователь может только включать/выключать и обновлять."""

    class Kind(models.TextChoices):
        SIGMAHQ_WEB  = "sigmahq_web",  "SigmaHQ - веб-атаки"
        SIGMAHQ_APP  = "sigmahq_app",  "SigmaHQ - приложения"
        MODSEC_CRS   = "modsec_crs",   "OWASP ModSecurity CRS"

    kind = models.CharField(max_length=30, choices=Kind.choices, unique=True)
    name = models.CharField(max_length=200)
    description = models.TextField(blank=True)
    url = models.URLField(blank=True,
        help_text="URL репозитория, откуда берутся правила")
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class SignatureImport(TenantModel):
    """Журнал загрузок правил. Один SignatureImport = одна попытка
    обновить правила из конкретного источника для конкретной организации.
    """

    class Status(models.TextChoices):
        QUEUED = "queued", "В очереди"
        RUN   = "run",   "Выполняется"
        DONE  = "done",  "Завершено"
        FAIL  = "fail",  "Ошибка"

    # импорт общий для платформы; у старых записей может быть указана организация
    organization = models.ForeignKey("accounts.Organization", on_delete=models.CASCADE,
                                     null=True, blank=True, related_name="+")
    feed = models.ForeignKey(SignatureFeed, on_delete=models.CASCADE,
                             related_name="imports")
    status = models.CharField(max_length=10, choices=Status.choices,
                              default=Status.RUN)
    rules_added    = models.PositiveIntegerField(default=0)
    rules_updated  = models.PositiveIntegerField(default=0)
    rules_skipped  = models.PositiveIntegerField(default=0)
    rules_total    = models.PositiveIntegerField(default=0,
                     help_text="Всего правил в источнике на момент импорта")
    error = models.TextField(blank=True)
    log = models.TextField(blank=True,
          help_text="Подробный лог работы импорта")
    started_at  = models.DateTimeField(auto_now_add=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    duration_ms = models.PositiveIntegerField(default=0)
    author = models.ForeignKey("accounts.User", null=True, blank=True,
                                on_delete=models.SET_NULL)

    class Meta:
        ordering = ["-started_at"]
        indexes = [models.Index(fields=["organization", "-started_at"])]

    def __str__(self):
        return f"{self.feed.name} / {self.started_at:%d.%m %H:%M}"


class SignatureRule(models.Model):
    """Правило общей библиотеки. Загружается из базы сигнатур один раз для платформы,
    организации добавляют к себе копии (Rule.library_rule)."""
    feed = models.ForeignKey(SignatureFeed, on_delete=models.CASCADE, related_name="rules")
    slug = models.SlugField(max_length=100, unique=True)
    name = models.CharField(max_length=300)
    description = models.TextField(blank=True)
    kind = models.CharField(max_length=20, choices=Rule.Kind.choices, default=Rule.Kind.SIMPLE)
    severity = models.CharField(max_length=10, choices=Rule.Severity.choices,
                                default=Rule.Severity.MEDIUM)
    attack_techniques = models.JSONField(default=list, blank=True)
    owasp = models.JSONField(default=list, blank=True)
    sigma_yaml = models.TextField()
    version = models.PositiveIntegerField(default=1)
    last_import = models.ForeignKey(SignatureImport, null=True, blank=True,
                                    on_delete=models.SET_NULL, related_name="changed_rules")
    last_change = models.CharField(max_length=10, blank=True, help_text="added | updated")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name
