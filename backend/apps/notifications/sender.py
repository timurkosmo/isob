# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Отправка уведомлений по каналам. Пишет каждую попытку в NotificationLog."""
import hmac
import hashlib
import json
import time
from urllib import request as urlrequest, error as urlerror

from django.core.mail import EmailMessage
from django.conf import settings
from django.utils import timezone

from .models import Channel, NotificationLog


def _split_recipients(raw: str):
    if not raw:
        return []
    out = []
    for chunk in raw.replace(",", "\n").split("\n"):
        v = chunk.strip()
        if v:
            out.append(v)
    return out


def _severity_passes(channel: Channel, severity: str) -> bool:
    if not channel.severity_filter:
        return True
    return severity in channel.severity_filter


def send(*, organization, event_kind, subject, body,
         severity="", object_type="", object_id="", channel=None, data=None):
    """Рассылает уведомление по всем включённым каналам организации.
    Если передан channel, отправляет только по нему (для тестовой отправки).
    Возвращает список созданных NotificationLog.
    """
    if channel:
        channels = [channel]
    else:
        channels = list(Channel.objects.filter(
            organization=organization, enabled=True))

    results = []
    for ch in channels:
        if not _severity_passes(ch, severity):
            continue
        log = _send_one(ch, organization, event_kind, subject, body,
                        severity, object_type, object_id, data)
        results.append(log)
    return results


def _send_one(ch, organization, event_kind, subject, body,
              severity, object_type, object_id, data=None):
    t0 = time.monotonic()
    log = NotificationLog(
        organization=organization,
        channel=ch,
        channel_name=ch.name,
        channel_kind=ch.kind,
        event_kind=event_kind,
        object_type=object_type,
        object_id=str(object_id) if object_id else "",
        severity=severity,
        subject=subject[:500],
    )
    try:
        if ch.kind == Channel.Kind.EMAIL:
            _send_email(ch, subject, body, log)
        else:
            _send_webhook(ch, organization, event_kind, subject, body,
                          severity, object_type, object_id, log, data)
        log.status = NotificationLog.Status.OK
    except Exception as ex:
        log.status = NotificationLog.Status.FAIL
        log.error = str(ex)[:2000]
    finally:
        log.duration_ms = int((time.monotonic() - t0) * 1000)
        log.save()
    return log


def _send_email(ch, subject, body, log):
    recipients = _split_recipients(ch.email_recipients)
    if not recipients:
        raise RuntimeError("В канале не указаны получатели")

    prefix = ch.email_subject_prefix or ""
    full_subject = f"{prefix} {subject}".strip() if prefix else subject
    log.recipients = ", ".join(recipients)[:1000]
    log.payload_preview = body[:4000]

    msg = EmailMessage(
        subject=full_subject,
        body=body,
        from_email=settings.DEFAULT_FROM_EMAIL,
        to=recipients,
    )
    msg.send(fail_silently=False)


def _send_webhook(ch, organization, event_kind, subject, body,
                  severity, object_type, object_id, log, data=None):
    if not ch.webhook_url:
        raise RuntimeError("Не указан URL webhook")

    payload = {
        "subject": subject,
        "body": body,
        "severity": severity,
        "event_kind": event_kind,
        "object_type": object_type,
        "object_id": str(object_id) if object_id else "",
        "organization": organization.name if organization else "",
        "ts": timezone.now().isoformat(),
        # структурированные поля для автоматической обработки получателем
        "data": data or {},
    }
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")

    headers = {"Content-Type": "application/json; charset=utf-8",
               "User-Agent": "ISOB-Notifier/1.0"}
    if isinstance(ch.webhook_headers, dict):
        for k, v in ch.webhook_headers.items():
            headers[str(k)] = str(v)

    if ch.webhook_secret:
        sig = hmac.new(ch.webhook_secret.encode(), data, hashlib.sha256).hexdigest()
        headers["X-ISOB-Signature"] = f"sha256={sig}"

    log.recipients = ch.webhook_url[:1000]
    log.payload_preview = data[:4000].decode("utf-8", errors="replace")

    req = urlrequest.Request(
        ch.webhook_url, data=data, headers=headers,
        method=(ch.webhook_method or "POST").upper())
    try:
        with urlrequest.urlopen(req, timeout=15) as resp:
            log.http_status = resp.status
            resp_body = resp.read(4000).decode("utf-8", errors="replace")
            log.response_preview = resp_body
            if resp.status >= 400:
                raise RuntimeError(f"HTTP {resp.status}: {resp_body[:200]}")
    except urlerror.HTTPError as ex:
        log.http_status = ex.code
        try:
            log.response_preview = ex.read(4000).decode("utf-8", errors="replace")
        except Exception:
            pass
        raise RuntimeError(f"HTTP {ex.code}: {log.response_preview[:200]}")
