# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

import json
import time
import socket

from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import connection
from django.shortcuts import render, redirect, get_object_or_404
from django.views.decorators.http import require_POST
from django.utils import timezone
from datetime import timedelta

from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped
from apps.notifications.models import Channel, NotificationLog
from apps.notifications.sender import send as notif_send
from siem_core.pagination import paginate
from .models import AuditEntry


@login_required
@require_perm("manage_org")
def admin_home(request):
    return redirect("admin_panel:system")


@login_required
@require_perm("manage_org")
def audit_log(request):
    qs = AuditEntry.objects.all()
    if not request.user.is_platform_staff and request.organization:
        qs = qs.filter(organization_id=request.organization.id)

    f = {
        "action":      request.GET.get("action", ""),
        "object_type": request.GET.getlist("object_type"),
        "user":        request.GET.get("user", ""),
        "range":       request.GET.get("range", ""),
    }
    if f["action"]:
        qs = qs.filter(action__icontains=f["action"])
    if f["object_type"]:
        qs = qs.filter(object_type__in=f["object_type"])
    if f["user"]:
        try:
            qs = qs.filter(user_id=int(f["user"]))
        except ValueError:
            pass
    hours = {"1h": 1, "24h": 24, "7d": 24 * 7, "30d": 24 * 30}.get(f["range"])
    if hours:
        qs = qs.filter(created_at__gte=timezone.now() - timedelta(hours=hours))

    page_obj = paginate(request, qs.order_by("-created_at"), per_page=50)

    object_types = (AuditEntry.objects.exclude(object_type="")
                    .values_list("object_type", flat=True).distinct()[:50])
    object_type_options = [(t, t) for t in sorted(object_types)]

    return render(request, "admin_panel/audit.html", {
        "page_obj":           page_obj,
        "entries":            page_obj.object_list,
        "filters":            f,
        "object_type_options": object_type_options,
    })


@login_required
@require_perm("manage_org")
def system_status(request):
    checks = []

    t0 = time.monotonic()
    try:
        with connection.cursor() as cur:
            cur.execute("SELECT 1")
        checks.append(("PostgreSQL", True,
                       f"{int((time.monotonic()-t0)*1000)} мс", ""))
    except Exception as ex:
        checks.append(("PostgreSQL", False, "—", str(ex)[:200]))

    try:
        import redis
        r = redis.Redis.from_url(getattr(settings, "REDIS_URL",
                                         "redis://valkey:6379/0"),
                                 socket_connect_timeout=2, socket_timeout=2)
        t0 = time.monotonic()
        r.ping()
        checks.append(("Valkey", True,
                       f"{int((time.monotonic()-t0)*1000)} мс", ""))
    except Exception as ex:
        checks.append(("Valkey", False, "—", str(ex)[:200]))

    kafka_host = "kafka"; kafka_port = 9092
    t0 = time.monotonic()
    try:
        with socket.create_connection((kafka_host, kafka_port), timeout=2):
            checks.append(("Kafka", True,
                           f"{int((time.monotonic()-t0)*1000)} мс", ""))
    except Exception as ex:
        checks.append(("Kafka", False, "—", str(ex)[:200]))

    try:
        import urllib.request
        t0 = time.monotonic()
        with urllib.request.urlopen(
            getattr(settings, "MEILI_URL", "http://meilisearch:7700") + "/health",
            timeout=2) as resp:
            ok = resp.status == 200
        checks.append(("Meilisearch", ok,
                       f"{int((time.monotonic()-t0)*1000)} мс", ""))
    except Exception as ex:
        checks.append(("Meilisearch", False, "—", str(ex)[:200]))

    stats = {}
    with connection.cursor() as cur:
        cur.execute("SELECT count(*) FROM raw_events")
        stats["events_total"] = cur.fetchone()[0]
        cur.execute("SELECT pg_size_pretty(pg_database_size(current_database()))")
        stats["db_size"] = cur.fetchone()[0]

    f = {"q": request.GET.get("q", ""), "status": request.GET.get("status", "")}
    if f["q"]:
        q = f["q"].lower()
        checks = [c for c in checks if q in c[0].lower()]
    if f["status"] == "ok":
        checks = [c for c in checks if c[1]]
    elif f["status"] == "fail":
        checks = [c for c in checks if not c[1]]

    return render(request, "admin_panel/system.html", {
        "checks": checks,
        "filters": f,
        "stats":  stats,
        "settings_info": {
            "debug":         settings.DEBUG,
            "allowed_hosts": settings.ALLOWED_HOSTS,
            "time_zone":     settings.TIME_ZONE,
            "now":           timezone.now(),
            "email_host":    settings.EMAIL_HOST,
            "email_port":    settings.EMAIL_PORT,
            "email_from":    settings.DEFAULT_FROM_EMAIL,
        },
    })


SEVERITIES = [
    ("critical", "Критично"),
    ("high",     "Высоко"),
    ("medium",   "Средне"),
    ("low",      "Низко"),
]


@login_required
@require_perm("manage_org")
def notifications_list(request):
    qs = Channel.objects.for_org(request.organization) if request.organization else Channel.objects.none()
    f = {
        "q":       request.GET.get("q", ""),
        "kind":    request.GET.getlist("kind"),
        "enabled": request.GET.getlist("enabled"),
    }
    if f["q"]:
        qs = qs.filter(name__icontains=f["q"])
    if f["kind"]:
        qs = qs.filter(kind__in=f["kind"])
    if f["enabled"]:
        vals = []
        if "1" in f["enabled"]: vals.append(True)
        if "0" in f["enabled"]: vals.append(False)
        if vals:
            qs = qs.filter(enabled__in=vals)

    page_obj = paginate(request, qs.order_by("name"), per_page=50)

    return render(request, "admin_panel/notifications.html", {
        "page_obj":        page_obj,
        "channels":        page_obj.object_list,
        "filters":         f,
        "kinds":           Channel.Kind.choices,
        "enabled_options": [("1", "включён"), ("0", "выключен")],
    })


def _parse_headers(raw):
    raw = (raw or "").strip()
    if not raw:
        return {}
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return {str(k): str(v) for k, v in data.items()}
    except json.JSONDecodeError:
        pass
    raise ValueError("Поле «Доп. заголовки» должно быть JSON-объектом")


@login_required
@require_perm("manage_org")
def notifications_create(request):
    from apps.tenancy.scoping import resolve_target_org
    if request.method == "POST":
        target_org = resolve_target_org(request)
        if not target_org:
            messages.error(request, "Выберите организацию")
            return redirect("admin_panel:notifications_create")
        try:
            headers = _parse_headers(request.POST.get("webhook_headers", ""))
        except ValueError as ex:
            messages.error(request, str(ex))
            return redirect("admin_panel:notifications_create")

        ch = Channel.objects.create(
            organization=target_org,
            name=request.POST["name"],
            kind=request.POST["kind"],
            email_recipients=request.POST.get("email_recipients", ""),
            email_subject_prefix=request.POST.get("email_subject_prefix", "[ИСОБ]"),
            webhook_url=request.POST.get("webhook_url", "").strip(),
            webhook_method=request.POST.get("webhook_method", "POST"),
            webhook_headers=headers,
            webhook_secret=request.POST.get("webhook_secret", ""),
            severity_filter=request.POST.getlist("severity_filter"),
            enabled=request.POST.get("enabled") == "on",
        )
        messages.success(request, "Канал создан")
        return redirect("admin_panel:notifications_edit", pk=ch.pk)

    return render(request, "admin_panel/notifications_form.html", {
        "kinds": Channel.Kind.choices,
        "severities": SEVERITIES,
        "channel": None,
    })


@login_required
@require_perm("manage_org")
def notifications_edit(request, pk):
    ch = get_object_or_404(Channel.objects.for_org(request.organization), pk=pk)
    if request.method == "POST":
        action = request.POST.get("action", "save")

        try:
            headers = _parse_headers(request.POST.get("webhook_headers", ""))
        except ValueError as ex:
            messages.error(request, str(ex))
            return redirect("admin_panel:notifications_edit", pk=ch.pk)

        ch.name = request.POST["name"]
        ch.kind = request.POST["kind"]
        ch.email_recipients = request.POST.get("email_recipients", "").strip()
        ch.email_subject_prefix = request.POST.get("email_subject_prefix", "[ИСОБ]")
        ch.webhook_url = request.POST.get("webhook_url", "").strip()
        ch.webhook_method = request.POST.get("webhook_method", "POST")
        ch.webhook_headers = headers
        ch.webhook_secret = request.POST.get("webhook_secret", "")
        ch.severity_filter = request.POST.getlist("severity_filter")
        ch.enabled = request.POST.get("enabled") == "on"
        ch.save()

        if action == "save_and_test":
            if ch.kind == Channel.Kind.EMAIL and not ch.email_recipients:
                messages.error(request, "Укажите хотя бы одного получателя для отправки теста")
                return redirect("admin_panel:notifications_edit", pk=ch.pk)
            if ch.kind != Channel.Kind.EMAIL and not ch.webhook_url:
                messages.error(request, "Укажите URL webhook для отправки теста")
                return redirect("admin_panel:notifications_edit", pk=ch.pk)

            log = notif_send(
                organization=request.organization,
                event_kind="test",
                subject="Тестовое сообщение из ИСОБ",
                body=(f"Это тестовое сообщение от канала «{ch.name}».\n\n"
                      f"Если вы его видите — канал настроен корректно.\n"
                      f"Время: {timezone.now():%d.%m.%Y %H:%M:%S}"),
                severity="low",
                object_type="test",
                object_id=ch.id,
                channel=ch,
            )
            if log and log[0].status == "ok":
                messages.success(request, "Сохранено. Тестовое сообщение отправлено.")
            else:
                err = log[0].error if log else "неизвестно"
                messages.error(request, f"Сохранено, но отправка не удалась: {err}")
        else:
            messages.success(request, "Канал сохранён")
        return redirect("admin_panel:notifications_edit", pk=ch.pk)

    recent_logs = ch.logs.order_by("-created_at")[:20]
    return render(request, "admin_panel/notifications_form.html", {
        "kinds": Channel.Kind.choices,
        "severities": SEVERITIES,
        "channel": ch,
        "recent_logs": recent_logs,
    })


@login_required
@require_perm("manage_org")
@require_POST
def notifications_toggle(request, pk):
    ch = get_object_or_404(
        Channel.objects.for_org(request.organization), pk=pk)
    ch.enabled = not ch.enabled
    ch.save(update_fields=["enabled"])
    return redirect("admin_panel:notifications")


@login_required
@require_perm("manage_org")
@require_POST
def notifications_delete(request, pk):
    ch = get_object_or_404(
        Channel.objects.for_org(request.organization), pk=pk)
    ch.delete()
    messages.success(request, "Канал удалён")
    return redirect("admin_panel:notifications")


@login_required
@require_perm("manage_org")
def notifications_logs(request):
    qs = scoped(NotificationLog, request).select_related("channel", "organization")
    f = {
        "q":           request.GET.get("q", ""),
        "status":      request.GET.getlist("status"),
        "channel":     request.GET.getlist("channel"),
        "event_kind":  request.GET.getlist("event_kind"),
        "range":       request.GET.get("range", ""),
    }
    if f["q"]:          qs = qs.filter(subject__icontains=f["q"])
    if f["status"]:     qs = qs.filter(status__in=f["status"])
    if f["channel"]:    qs = qs.filter(channel_id__in=f["channel"])
    if f["event_kind"]: qs = qs.filter(event_kind__in=f["event_kind"])
    hours = {"1h": 1, "24h": 24, "7d": 24*7, "30d": 24*30}.get(f["range"])
    if hours:
        qs = qs.filter(created_at__gte=timezone.now() - timedelta(hours=hours))

    page_obj = paginate(request, qs.order_by("-created_at"), per_page=50)

    channels = (Channel.objects.for_org(request.organization).order_by("name")
                if not request.all_orgs and request.organization else [])
    channel_options = [(str(c.id), c.name) for c in channels]
    event_kinds = [("alert","Оповещение"), ("incident","Инцидент"),
                   ("system","Система"), ("test","Тест")]

    return render(request, "admin_panel/notifications_logs.html", {
        "page_obj":           page_obj,
        "logs":               page_obj.object_list,
        "filters":            f,
        "status_options":     NotificationLog.Status.choices,
        "channel_options":    channel_options,
        "event_kind_options": event_kinds,
    })


@login_required
@require_perm("manage_org")
def notifications_log_detail(request, pk):
    log = get_object_or_404(scoped(NotificationLog, request), pk=pk)
    return render(request, "admin_panel/notifications_log_detail.html", {"log": log})


@login_required
@require_perm("manage_org")
def licenses(request):
    components = [
        ("Python",            "Python Software Foundation",                    "PSF License",     "Язык программирования платформы"),
        ("Django",            "Django Software Foundation",                    "BSD-3-Clause",    "Веб-фреймворк back-end"),
        ("Django REST framework", "Tom Christie and contributors",             "BSD-3-Clause",    "Построение REST API"),
        ("drf-spectacular",   "T. Bauer and contributors",                     "BSD-3-Clause",    "Автогенерация OpenAPI-схемы"),
        ("psycopg",           "The Psycopg Team",                              "LGPL-3.0",        "Драйвер PostgreSQL для Python"),
        ("dj-database-url",   "Kenneth Reitz, Jacob Kaplan-Moss",              "BSD-2-Clause",    "Разбор строки подключения к БД"),
        ("confluent-kafka",   "Confluent, Inc.",                               "Apache-2.0",      "Клиент Apache Kafka для Python"),
        ("redis-py",          "Redis Ltd. and contributors",                   "MIT",             "Клиент Redis для Python"),
        ("gunicorn",          "Benoit Chesneau and contributors",              "MIT",             "WSGI-сервер приложений"),
        ("PostgreSQL",        "The PostgreSQL Global Development Group",       "PostgreSQL License", "Основная реляционная СУБД"),
        ("Valkey",            "Linux Foundation",                              "BSD-3-Clause",     "In-memory key-value хранилище (форк Redis)"),
        ("Apache Kafka",      "The Apache Software Foundation",                "Apache-2.0",      "Очередь сообщений между воркерами"),
        ("Meilisearch",       "Meili SAS",                                     "MIT",             "Поисковый движок по событиям"),
        ("Nginx",             "F5, Inc.",                                      "BSD-2-Clause",    "Обратный прокси-сервер"),
        ("Alpine.js",         "Caleb Porzio and contributors",                 "MIT",             "JavaScript-фреймворк для интерактивности"),
        ("Tailwind CSS",      "Tailwind Labs Inc.",                            "MIT",             "CSS-фреймворк для оформления интерфейса"),
        ("Lucide",            "Lucide Contributors",                           "ISC",             "Набор SVG-иконок интерфейса"),
        ("Docker Engine",     "Docker, Inc.",                                  "Apache-2.0",      "Контейнерная среда исполнения"),
        ("Docker Compose",    "Docker, Inc.",                                  "Apache-2.0",      "Оркестрация набора контейнеров"),
        ("YAML",              "Clark Evans, Ingy döt Net, Oren Ben-Kiki",      "MIT",             "Формат описания правил Sigma"),
        ("Sigma",             "SigmaHQ (Florian Roth, Thomas Patzke и др.)",   "DRL-1.1",         "Открытый формат правил обнаружения"),
    ]
    return render(request, "admin_panel/licenses.html", {"components": components})



import csv
from django.http import StreamingHttpResponse


class _Echo:
    """Псевдо-файл для потокового CSV."""
    def write(self, value):
        return value


@login_required
@require_perm("manage_org")
def audit_export_csv(request):
    qs = AuditEntry.objects.all()
    if not request.user.is_platform_staff and request.organization:
        qs = qs.filter(organization_id=request.organization.id)

    action = request.GET.get("action", "")
    object_type = request.GET.getlist("object_type")
    user_id = request.GET.get("user", "")
    range_filter = request.GET.get("range", "")

    if action:
        qs = qs.filter(action__icontains=action)
    if object_type:
        qs = qs.filter(object_type__in=object_type)
    if user_id:
        try:
            qs = qs.filter(user_id=int(user_id))
        except ValueError:
            pass
    hours = {"1h": 1, "24h": 24, "7d": 168, "30d": 720}.get(range_filter)
    if hours:
        qs = qs.filter(created_at__gte=timezone.now() - timedelta(hours=hours))

    qs = qs.order_by("-created_at")[:50000]

    writer = csv.writer(_Echo(), delimiter=";")

    def rows():
        yield "\ufeff"
        yield writer.writerow(["Время", "Организация", "Пользователь",
                                "Действие", "Тип объекта", "ID объекта",
                                "Детали"])
        for e in qs.iterator():
            yield writer.writerow([
                e.created_at.strftime("%d.%m.%Y %H:%M:%S"),
                e.organization_id or "",
                e.user_id or "",
                e.action,
                e.object_type,
                e.object_id,
                str(e.payload)[:500],
            ])

    response = StreamingHttpResponse(rows(), content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = (
        f"attachment; filename=audit_{timezone.now():%Y%m%d_%H%M}.csv")
    return response
