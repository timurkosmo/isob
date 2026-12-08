# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib.auth.signals import (user_logged_in, user_logged_out,
                                          user_login_failed)
from django.dispatch import receiver
from django.utils import timezone

import logging

from .models import AuditEntry

log = logging.getLogger("siem")


def _write(organization_id, user_id, action, object_type="", object_id="", payload=None):
    AuditEntry.objects.create(
        organization_id=organization_id,
        user_id=user_id,
        action=action,
        object_type=object_type,
        object_id=str(object_id) if object_id else "",
        payload=payload or {},
    )


def _user_org(user):
    """Организация для записи аудита: выбранная одна или первая из членств."""
    sel = [i for i in (getattr(user, "org_selection", None) or []) if isinstance(i, int)]
    if len(sel) == 1:
        return sel[0]
    return (user.memberships.order_by("organization__name")
            .values_list("organization_id", flat=True).first())


def _get_client_ip(request):
    if request is None:
        return ""
    from siem_core.net import client_ip
    return client_ip(request)


def _auth_source(org):
    from apps.sources.models import Source
    from apps.sources.builtin import ensure_builtin_sources
    src = Source.objects.filter(organization=org, kind="auth_service",
                                is_builtin=True).first()
    return src or ensure_builtin_sources(org)["auth_service"]


def _write_auth_event(request, outcome, username, user_id=None, org_id=None):
    """Событие аутентификации в общий поток events.raw.

    Идёт через Kafka, как события от агентов, поэтому его видит коррелятор
    и правила подбора пароля работают и для входа в саму ИСОБ.
    Если Kafka недоступна, producer сам запишет событие в БД.
    Неудачный вход без организации относим к первой активной организации.
    """
    try:
        from apps.accounts.models import Organization
        from apps.ingest.producer import produce_events

        org = Organization.objects.filter(id=org_id).first() if org_id else None
        org = org or Organization.objects.filter(is_active=True).order_by("id").first()
        if not org:
            return
        event = {
            "organization_id": org.id,
            "asset_id": None,
            "source_id": _auth_source(org).id,
            "source_kind": "auth_service",
            "@timestamp": timezone.now().isoformat(),
            "event": {"kind": "event", "category": "authentication",
                      "action": "login", "outcome": outcome, "dataset": "isob.auth"},
            "source": {"ip": _get_client_ip(request) or "0.0.0.0"},
            "user": {"name": username or "", "id": str(user_id) if user_id else ""},
            "user_agent": {"original": request.META.get("HTTP_USER_AGENT", "") if request else ""},
        }
        produce_events("events.raw", [event], wait=False)
    except Exception:
        # ошибка записи события не должна ломать вход
        log.exception("auth event failed")


@receiver(user_logged_in)
def _logged_in(sender, request, user, **kwargs):
    org_id = _user_org(user)
    _write(org_id, user.id, "login")
    _write_auth_event(request, "success", user.username, user.id, org_id)


@receiver(user_logged_out)
def _logged_out(sender, request, user, **kwargs):
    if not user:
        return
    org_id = _user_org(user)
    _write(org_id, user.id, "logout")


@receiver(user_login_failed)
def _login_failed(sender, credentials, request=None, **kwargs):
    username = credentials.get("username", "")
    _write(None, None, "login_failed", payload={"username": username})
    _write_auth_event(request, "failure", username)
