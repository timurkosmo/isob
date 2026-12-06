# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Защита /login/ от перебора: не более MAX_ATTEMPTS неудачных попыток
с одного IP за WINDOW_SEC. При превышении IP блокируется на BLOCK_SEC.
"""
import redis
from django.conf import settings
from django.http import HttpResponse

from siem_core.net import client_ip

MAX_ATTEMPTS = 10
WINDOW_SEC = 300
BLOCK_SEC = 900

_redis = None


def _client():
    global _redis
    if _redis is None:
        _redis = redis.Redis.from_url(settings.REDIS_URL,
                                      socket_connect_timeout=2, socket_timeout=2)
    return _redis


class LoginRateLimitMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if not (request.method == "POST" and request.path == "/login/"):
            return self.get_response(request)

        ip = client_ip(request)
        key, block_key = f"login:attempts:{ip}", f"login:block:{ip}"
        try:
            r = _client()
            if r.get(block_key):
                return HttpResponse("Слишком много попыток входа. Попробуйте позже.",
                                    status=429, content_type="text/plain; charset=utf-8")
        except redis.RedisError:
            # Valkey недоступен - пропускаем без ограничения, вход важнее
            return self.get_response(request)

        response = self.get_response(request)
        try:
            if 300 <= response.status_code < 400:   # успешный вход - редирект
                r.delete(key)
            else:
                n = r.incr(key)
                if n == 1:
                    r.expire(key, WINDOW_SEC)
                if n >= MAX_ATTEMPTS:
                    r.setex(block_key, BLOCK_SEC, "1")
        except redis.RedisError:
            pass
        return response
