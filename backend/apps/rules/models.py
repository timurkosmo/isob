# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.db import models
from apps.tenancy.models import TenantModel


class Rule(TenantModel):
    class Severity(models.TextChoices):
        CRITICAL = "critical", "Критичная"
        HIGH     = "high",     "Высокая"
        MEDIUM   = "medium",   "Средняя"
        LOW      = "low",      "Низкая"

    class State(models.TextChoices):
        DRAFT    = "draft",    "Черновик"
        TESTING  = "testing",  "Тестирование"
        ENABLED  = "enabled",  "Включено"
        DISABLED = "disabled", "Выключено"

    class Kind(models.TextChoices):
        SIMPLE   = "simple",   "Простое"
        THRESHOLD= "threshold","Пороговое"
        MULTISTEP= "multistep","Многошаговое"
        MODEL    = "model",    "ИИ-модель"

    slug = models.SlugField(max_length=100)
    name = models.CharField(max_length=300)
    description = models.TextField(blank=True)
    kind = models.CharField(max_length=20, choices=Kind.choices, default=Kind.SIMPLE)
    severity = models.CharField(max_length=10, choices=Severity.choices, default=Severity.MEDIUM)
    attack_techniques = models.JSONField(default=list, blank=True)
    owasp = models.JSONField(default=list, blank=True)
    state = models.CharField(max_length=10, choices=State.choices, default=State.DRAFT)
    sigma_yaml = models.TextField(blank=True)
    version = models.PositiveIntegerField(default=1)
    # результат разбора коррелятором: '' - не проверено, ok, error
    exec_status = models.CharField(max_length=10, blank=True, default="")
    exec_error = models.TextField(blank=True)
    exec_checked_at = models.DateTimeField(null=True, blank=True)
    # копия правила из библиотеки баз сигнатур: текст обновляется при загрузке базы
    library_rule = models.ForeignKey("signatures.SignatureRule", null=True, blank=True,
                                     on_delete=models.SET_NULL, related_name="org_rules")

    class Meta:
        unique_together = [("organization", "slug")]


class RuleVersion(models.Model):
    rule = models.ForeignKey(Rule, on_delete=models.CASCADE, related_name="versions")
    version = models.PositiveIntegerField()
    sigma_yaml = models.TextField()
    author = models.ForeignKey("accounts.User", null=True, on_delete=models.SET_NULL)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = [("rule", "version")]
