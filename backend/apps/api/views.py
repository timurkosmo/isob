# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Health-check эндпойнты для внешнего мониторинга."""
import logging
import socket
import time

from django.db import connection
from django.conf import settings
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView


log = logging.getLogger("siem")


def _fail(component, ex):
    """Наружу только факт отказа, подробности в лог сервера."""
    log.warning("health: %s недоступен: %s", component, ex)
    return {"ok": False}


class Health(APIView):
    """Базовая проверка живучести. Отвечает если Django поднят."""
    permission_classes = [AllowAny]
    authentication_classes = []

    def get(self, request):
        return Response({"status": "ok"})


class HealthDeep(APIView):
    """Расширенная проверка: БД, Valkey, Kafka.
    Возвращает 200 если все критичные компоненты в норме, 503 иначе."""
    permission_classes = [AllowAny]
    authentication_classes = []

    def get(self, request):
        checks = {}
        overall_ok = True

        # PostgreSQL - критичен
        t0 = time.monotonic()
        try:
            with connection.cursor() as cur:
                cur.execute("SELECT 1")
            checks["postgres"] = {
                "ok": True,
                "latency_ms": int((time.monotonic() - t0) * 1000),
            }
        except Exception as ex:
            checks["postgres"] = _fail("postgres", ex)
            overall_ok = False

        # Valkey - не критичен для /health, но проверим
        try:
            import redis
            r = redis.Redis.from_url(
                getattr(settings, "REDIS_URL", "redis://valkey:6379/0"),
                socket_connect_timeout=2, socket_timeout=2,
            )
            t0 = time.monotonic()
            r.ping()
            checks["valkey"] = {
                "ok": True,
                "latency_ms": int((time.monotonic() - t0) * 1000),
            }
        except Exception as ex:
            checks["valkey"] = _fail("valkey", ex)

        # Kafka
        try:
            t0 = time.monotonic()
            with socket.create_connection(("kafka", 9092), timeout=2):
                checks["kafka"] = {
                    "ok": True,
                    "latency_ms": int((time.monotonic() - t0) * 1000),
                }
        except Exception as ex:
            checks["kafka"] = _fail("kafka", ex)

        status = 200 if overall_ok else 503
        return Response({"status": "ok" if overall_ok else "degraded",
                          "checks": checks}, status=status)
