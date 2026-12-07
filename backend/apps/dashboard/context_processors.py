# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Глобальный контекст для всех шаблонов. Брендинг и адреса."""
from urllib.parse import urlparse

from django.conf import settings


def branding(request):
    ingest = settings.ISOB_INGEST_URL
    return {
        "brand": {
            "logo_url":    settings.STATIC_URL + "img/vis-logo.svg",
            "logo_alt":    "VIS.center",
            "name":        "ИСОБ",
            "full_name":   "Информационная система обеспечения безопасности",
            "tagline":     "Платформа мониторинга информационной безопасности",
            "company":     "VIS.center",
            "company_url": "https://vis.center",
        },
        "ingest_base": ingest,                       # https://siem.vis.center
        "ingest_host": urlparse(ingest).hostname,    # siem.vis.center
    }
