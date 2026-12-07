# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Эндпойнты приёма событий. Токен - от Integration.

401 - токен неизвестен. 403 - интеграция выключена или актив отключён:
агент в этом случае пропускает строки, а не копит их.
"""
import json
import logging

from django.http import JsonResponse
from django.utils import timezone
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_POST, require_GET

from apps.integrations.models import Integration
from .producer import produce_events

log = logging.getLogger("isob.ingest")

MAX_BATCH = 1000
MAX_BODY  = 10 * 1024 * 1024


def _find(request):
    """Интеграция по токену без учёта включённости или None."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth[7:].strip()
    if not token:
        return None
    return (Integration.objects.select_related("asset", "source", "organization")
            .filter(token=token).first())


def _bad(msg, status=400):
    return JsonResponse({"ok": False, "error": msg}, status=status)


def _guard(request):
    """(integration, None) если приём разрешён, иначе (None, ответ с ошибкой)."""
    i = _find(request)
    if i is None:
        return None, _bad("Invalid or missing token", status=401)
    if i.asset.status == "disabled":
        return None, _bad("Asset disabled", status=403)
    if not i.enabled:
        return None, _bad("Integration disabled", status=403)
    if _content_length(request) > MAX_BODY:
        return None, _bad("Payload too large", status=413)
    return i, None


def _update_stats(integration, count):
    now = timezone.now()
    integration.last_event_at = now
    integration.state = Integration.State.OK
    integration.eps = round((integration.eps or 0) * 0.9 + count * 0.1, 2)
    integration.save(update_fields=["last_event_at", "state", "eps"])


def _tag(ev, integration):
    if not isinstance(ev, dict):
        ev = {"raw": str(ev)}
    ev["organization_id"] = integration.organization_id
    ev["asset_id"]        = integration.asset_id
    ev["integration_id"]  = integration.id
    ev["source_id"]       = integration.source_id
    ev.setdefault("source_kind", integration.source.kind)
    return ev


def _content_length(request):
    try:
        return int(request.META.get("CONTENT_LENGTH") or 0)
    except (TypeError, ValueError):
        return 0


@require_GET
def ping(request):
    i = _find(request)
    return JsonResponse({
        "ok": True,
        "ts": timezone.now().isoformat(),
        "authenticated": i is not None,
        "accepting": bool(i and i.enabled and i.asset.status != "disabled"),
        "integration_enabled": bool(i and i.enabled),
        "asset_disabled": bool(i and i.asset.status == "disabled"),
        "integration": i.name if i else None,
        "asset":  i.asset.name if i else None,
        "source": i.source.name if i else None,
    })


@csrf_exempt
@require_POST
def ingest_events(request):
    i, err = _guard(request)
    if err:
        return err
    try:
        body = request.body.decode("utf-8")
        payload = json.loads(body) if body else []
    except (UnicodeDecodeError, json.JSONDecodeError) as ex:
        return _bad(f"Invalid JSON: {ex}")

    if isinstance(payload, dict):
        events_in = [payload]
    elif isinstance(payload, list):
        events_in = payload
    else:
        return _bad("Expected JSON object or array")

    if len(events_in) > MAX_BATCH:
        return _bad(f"Too many events (>{MAX_BATCH})", status=413)

    tagged = [_tag(e, i) for e in events_in]
    sent, errors = produce_events("events.raw", tagged)
    if tagged:
        _update_stats(i, len(tagged))
    return JsonResponse({"ok": True, "accepted": len(tagged), "errors": errors}, status=202)


@csrf_exempt
@require_POST
def ingest_nginx(request):
    i, err = _guard(request)
    if err:
        return err
    body = request.body.decode("utf-8", errors="replace")
    lines = [l for l in body.splitlines() if l.strip()]
    if len(lines) > MAX_BATCH:
        return _bad(f"Too many lines (>{MAX_BATCH})", status=413)

    tagged = [_tag({"line": line}, i) for line in lines]
    sent, errors = produce_events("events.raw", tagged)
    if tagged:
        _update_stats(i, len(tagged))
    return JsonResponse({"ok": True, "accepted": len(tagged), "errors": errors}, status=202)
