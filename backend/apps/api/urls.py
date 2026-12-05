import socket
import time

from django.db import connection
from django.conf import settings
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView


class Health(APIView):
    """Базовая проверка живучести. Отвечает если Django поднят."""
    permission_classes = [AllowAny]

    def get(self, request):
        return Response({"status": "ok"})


class HealthDeep(APIView):
    """Расширенная проверка: БД, Valkey, Kafka, Meilisearch.
    Возвращает 200 если все критичные компоненты в норме, 503 иначе."""
    permission_classes = [AllowAny]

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
            checks["postgres"] = {"ok": False, "error": str(ex)[:200]}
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
            checks["valkey"] = {"ok": False, "error": str(ex)[:200]}

        # Kafka
        try:
            t0 = time.monotonic()
            with socket.create_connection(("kafka", 9092), timeout=2):
                checks["kafka"] = {
                    "ok": True,
                    "latency_ms": int((time.monotonic() - t0) * 1000),
                }
        except Exception as ex:
            checks["kafka"] = {"ok": False, "error": str(ex)[:200]}

        status = 200 if overall_ok else 503
        return Response({"status": "ok" if overall_ok else "degraded",
                          "checks": checks}, status=status)


from django.urls import path

urlpatterns = [
    path("health/", Health.as_view()),
    path("health/deep/", HealthDeep.as_view()),
]
