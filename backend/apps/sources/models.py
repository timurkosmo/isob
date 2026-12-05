# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Источники — справочник типов журналов, которые ИСОБ умеет принимать.

Это каталог: nginx_access, WAF ModSecurity, Syslog и т.д.
Конкретное подключение актива к источнику — в приложении integrations.
"""
from django.db import models
from apps.tenancy.models import TenantModel


class Source(TenantModel):
    class Kind(models.TextChoices):
        NGINX_ACCESS = "nginx_access",    "nginx access"
        NGINX_ERROR  = "nginx_error",     "nginx error"
        APP_JSON     = "app_json",        "Приложение (JSON)"
        AUTH_SERVICE = "auth_service",    "Сервис аутентификации"
        WAF_MOD      = "waf_modsecurity", "WAF ModSecurity"
        SYSLOG       = "syslog",          "Syslog"
        DOCKER       = "docker",          "Docker"
        CUSTOM       = "custom",          "Произвольный JSON"

    name = models.CharField(max_length=200, help_text="Отображаемое имя источника")
    kind = models.CharField(max_length=30, choices=Kind.choices)
    description = models.TextField(blank=True,
        help_text="Для чего этот источник, какие поля ожидаются")
    parser = models.CharField(max_length=50, default="auto",
        help_text="Какой парсер применять: auto, nginx_combined, json, none")
    sample_payload = models.TextField(blank=True,
        help_text="Пример сообщения, которое принимает источник")
    is_builtin = models.BooleanField(default=False,
        help_text="Встроенный источник, нельзя удалить")
    enabled = models.BooleanField(default=True)

    class Meta:
        unique_together = [("organization", "name")]
        ordering = ["name"]

    def __str__(self):
        return self.name
