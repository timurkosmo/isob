# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Глобальный контекст для всех шаблонов. Брендинг."""
from django.conf import settings


def branding(request):
    return {
        "brand": {
            "logo_url":    settings.STATIC_URL + "img/vis-logo.svg",
            "logo_alt":    "VIS.center",
            "name":        "ИСОБ",
            "full_name":   "Информационная система обеспечения безопасности",
            "tagline":     "Платформа мониторинга информационной безопасности",
            "company":     "VIS.center",
            "company_url": "https://vis.center",
        }
    }
