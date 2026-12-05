# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib.auth.signals import (user_logged_in, user_logged_out,
                                          user_login_failed)
from django.dispatch import receiver
from django.utils import timezone

from .models import AuditEntry


def _write(organization_id, user_id, action, object_type="", object_id="", payload=None):
    AuditEntry.objects.create(
        organization_id=organization_id,
        user_id=user_id,
        action=action,
        object_type=object_type,
        object_id=str(object_id) if object_id else "",
        payload=payload or {},
    )


def _get_client_ip(request):
    if request is None:
        return ""
    xff = request.META.get("HTTP_X_FORWARDED_FOR", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "")


def _write_auth_event(request, outcome, username, user_id=None, org_id=None):
    """Пишет событие аутентификации в raw_events для коррелятора."""
    try:
        from apps.events.store import EventStore
        from apps.accounts.models import Organization

        # Без организации — пишем в первую активную (или пропускаем)
        if org_id is None:
            org = Organization.objects.filter(is_active=True).order_by("id").first()
            if not org:
                return
            org_id = org.id

        ip = _get_client_ip(request)
        ua = request.META.get("HTTP_USER_AGENT", "") if request else ""

        event = {
            "organization_id": org_id,
            "asset_id": None,
            "source_id": 0,  # нет источника — это внутреннее событие
            "@timestamp": timezone.now().isoformat(),
            "event": {
                "kind": "event",
                "category": "authentication",
                "action": "login",
                "outcome": outcome,  # success | failure
                "dataset": "isob.auth",
            },
            "source": {"ip": ip or "0.0.0.0"},
            "user": {"name": username or "", "id": str(user_id) if user_id else ""},
            "user_agent": {"original": ua},
        }
        EventStore().write_batch([event])
    except Exception:
        # Нельзя ломать логин из-за ошибки записи события
        pass


@receiver(user_logged_in)
def _logged_in(sender, request, user, **kwargs):
    org_id = (request.session.get("org_id")
              if request and hasattr(request, "session") else None)
    _write(org_id, user.id, "login")
    _write_auth_event(request, "success", user.username, user.id, org_id)


@receiver(user_logged_out)
def _logged_out(sender, request, user, **kwargs):
    if not user:
        return
    org_id = (request.session.get("org_id")
              if request and hasattr(request, "session") else None)
    _write(org_id, user.id, "logout")


@receiver(user_login_failed)
def _login_failed(sender, credentials, request=None, **kwargs):
    username = credentials.get("username", "")
    _write(None, None, "login_failed", payload={"username": username})
    _write_auth_event(request, "failure", username)
