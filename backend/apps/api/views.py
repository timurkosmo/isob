# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Health-check эндпойнты для внешнего мониторинга."""
import logging
import socket
import time

from django.conf import settings
from django.db import connection
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiExample, extend_schema
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

log = logging.getLogger("siem")


def _fail(component, ex):
    """Наружу только факт отказа, подробности в лог сервера."""
    log.warning("health: %s недоступен: %s", component, ex)
    return {"ok": False}


class Health(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    @extend_schema(tags=["Мониторинг"], summary="ИСОБ отвечает", auth=[],
                   responses={200: OpenApiTypes.OBJECT},
                   examples=[OpenApiExample("Ответ", value={"status": "ok"}, response_only=True)])
    def get(self, request):
        return Response({"status": "ok"})


class HealthDeep(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []

    @extend_schema(
        tags=["Мониторинг"], summary="Доступность PostgreSQL, Valkey, Kafka", auth=[],
        description="200 - база данных доступна, 503 - нет. Тексты ошибок пишутся в журнал сервера.",
        responses={200: OpenApiTypes.OBJECT, 503: OpenApiTypes.OBJECT},
        examples=[OpenApiExample("Ответ", response_only=True, value={
            "status": "ok", "checks": {"postgres": {"ok": True, "latency_ms": 1},
                                       "valkey": {"ok": True, "latency_ms": 0},
                                       "kafka": {"ok": True, "latency_ms": 1}}})])
    def get(self, request):
        checks, overall_ok = {}, True

        t0 = time.monotonic()
        try:
            with connection.cursor() as cur:
                cur.execute("SELECT 1")
            checks["postgres"] = {"ok": True, "latency_ms": int((time.monotonic() - t0) * 1000)}
        except Exception as ex:
            checks["postgres"] = _fail("postgres", ex)
            overall_ok = False

        try:
            import redis
            r = redis.Redis.from_url(getattr(settings, "REDIS_URL", "redis://valkey:6379/0"),
                                     socket_connect_timeout=2, socket_timeout=2)
            t0 = time.monotonic()
            r.ping()
            checks["valkey"] = {"ok": True, "latency_ms": int((time.monotonic() - t0) * 1000)}
        except Exception as ex:
            checks["valkey"] = _fail("valkey", ex)

        try:
            t0 = time.monotonic()
            with socket.create_connection(("kafka", 9092), timeout=2):
                checks["kafka"] = {"ok": True, "latency_ms": int((time.monotonic() - t0) * 1000)}
        except Exception as ex:
            checks["kafka"] = _fail("kafka", ex)

        return Response({"status": "ok" if overall_ok else "degraded", "checks": checks},
                        status=200 if overall_ok else 503)
