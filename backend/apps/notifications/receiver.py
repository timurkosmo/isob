# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Входящие webhook-и. Простой эхо-приёмник для отладки."""
import json
import logging

from django.http import JsonResponse, HttpResponseBadRequest
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST

log = logging.getLogger("isob.webhooks")


@csrf_exempt
@require_POST
def echo(request):
    """Принимает POST, логирует заголовки и тело, отвечает echo-ответом.

    Используется для тестирования исходящих webhook-ов ИСОБ:
    в канале указать URL https://webhooks.siem.vis.center/webhooks/echo/
    и смотреть результат в журнале отправок.
    """
    try:
        body_text = request.body.decode("utf-8", errors="replace")
    except Exception:
        body_text = "<binary>"

    headers = {k: v for k, v in request.headers.items()}
    log.info("webhook echo: headers=%s body=%s", headers, body_text[:1000])

    # Пытаемся распарсить JSON, чтобы вернуть структурированный ответ
    try:
        payload = json.loads(body_text)
    except (json.JSONDecodeError, ValueError):
        payload = None

    return JsonResponse({
        "ok": True,
        "message": "echo from ISOB webhooks",
        "received_subject": (payload or {}).get("subject", ""),
        "received_severity": (payload or {}).get("severity", ""),
        "content_type": request.content_type,
        "size_bytes": len(request.body),
        "signature_present": "X-Isob-Signature" in headers or "x-isob-signature" in {k.lower() for k in headers},
    })
