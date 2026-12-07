# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from .base import *   # noqa

DEBUG = True

# В dev принимаем любые Host-заголовки, удобно для 192.168.x и localhost.
ALLOWED_HOSTS = ["*"]

# CSRF: явно перечисляем доверенные Origin'ы, через которые ходит фронт.
# Протокол обязателен, пишем https, потому что TLS терминирует внешний nginx.
CSRF_TRUSTED_ORIGINS = [
    "https://siem.vis.center",
    "http://127.0.0.1:8000",
    "http://localhost:8000",
]

# За внешним HTTPS-прокси.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
USE_X_FORWARDED_HOST = True
