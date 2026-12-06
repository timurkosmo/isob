# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Встроенные источники организации.

Миграция 0003 создаёт их только для организаций, которые уже были в БД
на момент миграции. Для новых организаций источники создаются здесь.
"""
from .models import Source

BUILTIN = [
    ("nginx_access",    "nginx access",          "Access-логи nginx (combined).",   "nginx_combined"),
    ("nginx_error",     "nginx error",           "Error-логи nginx.",               "none"),
    ("app_json",        "Приложение (JSON)",     "Логи приложений в JSON по ECS.",  "json"),
    ("auth_service",    "Сервис аутентификации", "События входа SSO/LDAP.",         "json"),
    ("waf_modsecurity", "WAF ModSecurity",       "Логи WAF ModSecurity / CRS.",     "json"),
    ("syslog",          "Syslog",                "Системный журнал RFC 5424.",      "none"),
    ("docker",          "Docker",                "Логи контейнеров Docker.",        "json"),
    ("custom",          "Произвольный источник", "Произвольные JSON-события.",      "json"),
]


def ensure_builtin_sources(organization):
    """Создаёт недостающие встроенные источники. Возвращает {kind: Source}."""
    result = {}
    for kind, name, desc, parser in BUILTIN:
        src = Source.objects.filter(organization=organization, kind=kind,
                                    is_builtin=True).first()
        if src is None:
            if Source.objects.filter(organization=organization, name=name).exists():
                name = f"{name} ({kind})"
            src = Source.objects.create(
                organization=organization, kind=kind, name=name,
                description=desc, parser=parser, is_builtin=True)
        result[kind] = src
    return result
