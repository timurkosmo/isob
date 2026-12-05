"""Защита /login/ от перебора: не более N неудачных попыток с одного IP
за окно времени. При превышении - 429 на время блокировки.
"""
import time
import redis

from django.conf import settings
from django.http import HttpResponse

MAX_ATTEMPTS = 10
WINDOW_SEC   = 300   # 5 минут окно
BLOCK_SEC    = 900   # 15 минут блокировка после превышения


_redis = None


def _client():
    global _redis
    if _redis is None:
        _redis = redis.Redis.from_url(
            getattr(settings, "REDIS_URL", "redis://valkey:6379/0"),
            socket_connect_timeout=2, socket_timeout=2,
        )
    return _redis


def _client_ip(request):
    xff = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "0.0.0.0")


class LoginRateLimitMiddleware:
    """Ставим перед SessionMiddleware через настройки."""
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # Трекаем только POST /login/
        if request.method == "POST" and request.path == "/login/":
            ip = _client_ip(request)
            key = f"login:attempts:{ip}"
            block_key = f"login:block:{ip}"
            try:
                r = _client()
                if r.get(block_key):
                    return HttpResponse(
                        "Слишком много попыток входа. Попробуйте позже.",
                        status=429, content_type="text/plain; charset=utf-8")
                # Получаем ответ и смотрим - успешен ли логин
                response = self.get_response(request)
                # Если редирект - логин успешен, чистим счётчик
                if 300 <= response.status_code < 400:
                    r.delete(key)
                    return response
                # Иначе инкрементируем
                n = r.incr(key)
                if n == 1:
                    r.expire(key, WINDOW_SEC)
                if n >= MAX_ATTEMPTS:
                    r.setex(block_key, BLOCK_SEC, "1")
                return response
            except redis.RedisError:
                # Если Valkey упал - пропускаем без блокировки
                return self.get_response(request)

        return self.get_response(request)
