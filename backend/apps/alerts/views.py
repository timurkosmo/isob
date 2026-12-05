# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from datetime import timedelta
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_POST

from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped
from siem_core.pagination import paginate
from siem_core.time_range import parse as parse_time_range
from .models import Alert


@login_required
def alert_list(request):
    qs = (scoped(Alert, request)
          .select_related("rule", "asset", "organization"))
    f = {
        "q":            request.GET.get("q", ""),
        "severity":     request.GET.getlist("severity"),
        "status":       request.GET.getlist("status"),
        "organization": request.GET.getlist("organization"),
    }
    if f["severity"]: qs = qs.filter(severity__in=f["severity"])
    if f["status"]:   qs = qs.filter(status__in=f["status"])
    if f["q"]:        qs = qs.filter(rule__name__icontains=f["q"])
    if f["organization"]:
        qs = qs.filter(organization_id__in=f["organization"])

    tr = parse_time_range(request)
    qs = qs.filter(created_at__gte=tr["since"], created_at__lte=tr["until"])
    f["range"]   = tr["range"]
    f["from_ms"] = tr["from_ms"]
    f["to_ms"]   = tr["to_ms"]
    f["refresh"] = tr["refresh"]

    sort = request.GET.get("sort", "-created_at")
    allowed_sort = {"created_at", "-created_at", "severity", "-severity",
                    "status", "-status", "rule__name", "-rule__name"}
    if sort not in allowed_sort:
        sort = "-created_at"
    f["sort"] = sort
    group_mode = request.GET.get("grouped") == "1"
    f["grouped"] = "1" if group_mode else ""

    if group_mode:
        from django.db.models import Count, Max, Min
        grouped_qs = (qs.values("rule_id", "rule__name", "subject_ip",
                                 "severity", "asset_id", "asset__name",
                                 "organization__name")
                        .annotate(cnt=Count("id"),
                                   last=Max("created_at"),
                                   first=Min("created_at"))
                        .order_by("-last"))
        page_obj = paginate(request, grouped_qs, per_page=50)
        alerts = list(page_obj.object_list)
        # Пропускаем блок логов уведомлений для группировки
    else:
        page_obj = paginate(request, qs.order_by(sort), per_page=50)
        alerts = list(page_obj.object_list)

    # Для каждого alert подгружаем уведомления (только в обычном режиме)
    if not group_mode:
        from apps.notifications.models import NotificationLog
        alert_ids = [str(a.id) for a in alerts]
        logs = (NotificationLog.objects
                .filter(object_type="alert", object_id__in=alert_ids)
                .select_related("channel")
                .order_by("-created_at"))
        log_map = {}
        for l in logs:
            log_map.setdefault(l.object_id, []).append(l)
        for a in alerts:
            a.sent_logs = log_map.get(str(a.id), [])

    return render(request, "alerts/list.html", {
        "page_obj": page_obj,
        "alerts":   alerts,
        "group_mode": group_mode,
        "filters":  f,
        "severities": Alert.Severity.choices,
        "statuses":   Alert.Status.choices,
    })


@login_required
def alert_detail(request, pk):
    a = get_object_or_404(
        scoped(Alert, request).select_related("rule", "asset", "organization"),
        pk=pk)

    from apps.notifications.models import NotificationLog
    logs = (NotificationLog.objects
            .filter(object_type="alert", object_id=str(a.id))
            .select_related("channel")
            .order_by("-created_at"))

    from apps.ai.models import AIJob
    ai_jobs = (AIJob.objects
               .filter(organization=a.organization,
                       object_type="alert", object_id=a.id)
               .select_related("profile")
               .order_by("-created_at")[:10])

    return render(request, "alerts/detail.html", {
        "alert":     a,
        "statuses":  Alert.Status.choices,
        "sent_logs": logs,
        "ai_jobs":   ai_jobs,
    })


@login_required
@require_perm("handle_incidents")
@require_POST
def alert_set_status(request, pk):
    a = get_object_or_404(scoped(Alert, request).select_related("organization"), pk=pk)
    if request.all_orgs:
        request.session["org_id"] = a.organization_id
        request.session["all_orgs"] = False
    new_status = request.POST.get("status")
    valid = {s for s, _ in Alert.Status.choices}
    if new_status in valid:
        a.status = new_status
        a.note   = request.POST.get("note", "")
        a.save(update_fields=["status", "note"])
        messages.success(request, "Статус изменён")
    return redirect("alerts:detail", pk=pk)


# ---------- Журнал отправок ----------

from apps.notifications.models import Channel, NotificationLog


@login_required
def notifications_logs(request):
    qs = scoped(NotificationLog, request).select_related("channel", "organization")
    f = {
        "q":            request.GET.get("q", ""),
        "status":       request.GET.getlist("status"),
        "channel":      request.GET.getlist("channel"),
        "event_kind":   request.GET.getlist("event_kind"),
        "range":        request.GET.get("range", ""),
        "organization": request.GET.getlist("organization"),
    }
    if f["q"]:          qs = qs.filter(subject__icontains=f["q"])
    if f["status"]:     qs = qs.filter(status__in=f["status"])
    if f["channel"]:    qs = qs.filter(channel_id__in=f["channel"])
    if f["event_kind"]: qs = qs.filter(event_kind__in=f["event_kind"])
    if f["organization"]:
        qs = qs.filter(organization_id__in=f["organization"])
    _hours = {"1h":1, "24h":24, "7d":24*7, "30d":24*30}.get(f["range"])
    if _hours:
        qs = qs.filter(created_at__gte=timezone.now() - timedelta(hours=_hours))

    sort = request.GET.get("sort", "-created_at")
    allowed_sort = {"created_at", "-created_at", "severity", "-severity",
                    "status", "-status", "rule__name", "-rule__name"}
    if sort not in allowed_sort:
        sort = "-created_at"
    f["sort"] = sort
    page_obj = paginate(request, qs.order_by(sort), per_page=50)
    channels = (Channel.objects.for_org(request.organization).order_by("name")
                if not request.all_orgs and request.organization else [])
    channel_options = [(str(c.id), c.name) for c in channels]
    event_kinds = [("alert","Оповещение"), ("incident","Инцидент"),
                   ("system","Система"), ("test","Тест")]
    return render(request, "alerts/notifications_logs.html", {
        "page_obj":           page_obj,
        "logs":               page_obj.object_list,
        "filters":            f,
        "status_options":     NotificationLog.Status.choices,
        "channel_options":    channel_options,
        "event_kind_options": event_kinds,
    })


@login_required
def notifications_log_detail(request, pk):
    log = get_object_or_404(scoped(NotificationLog, request), pk=pk)
    return render(request, "alerts/notifications_log_detail.html", {"log": log})


# ---------- ИИ-действия ----------

from apps.ai.enqueue import enqueue as _ai_enqueue
from apps.ai.models import AIProfile as _AIProfile


@login_required
@require_POST
def alert_ai_classify(request, pk):
    a = get_object_or_404(scoped(Alert, request).select_related("organization"), pk=pk)
    job, err = _ai_enqueue(
        organization=a.organization,
        task_kind=_AIProfile.TaskKind.CLASSIFY_ALERT,
        object_type="alert",
        object_id=a.id,
        payload={"alert_id": a.id},
    )
    if err:
        messages.error(request, err)
    else:
        messages.success(request,
            f"Задание на классификацию поставлено (профиль: {job.profile.name})")
    return redirect("alerts:detail", pk=a.pk)


@login_required
@require_POST
def alert_ai_triage(request, pk):
    a = get_object_or_404(scoped(Alert, request).select_related("organization"), pk=pk)
    job, err = _ai_enqueue(
        organization=a.organization,
        task_kind=_AIProfile.TaskKind.TRIAGE_SUGGEST,
        object_type="alert",
        object_id=a.id,
        payload={"alert_id": a.id},
    )
    if err:
        messages.error(request, err)
    else:
        messages.success(request,
            f"Задание на подсказку реагирования поставлено (профиль: {job.profile.name})")
    return redirect("alerts:detail", pk=a.pk)






from siem_core.exports import dispatch_export


@login_required
def alerts_export(request):
    qs = (scoped(Alert, request)
          .select_related("rule", "asset", "organization"))

    severity = request.GET.getlist("severity")
    status = request.GET.getlist("status")
    q = request.GET.get("q", "")
    if severity: qs = qs.filter(severity__in=severity)
    if status:   qs = qs.filter(status__in=status)
    if q:        qs = qs.filter(rule__name__icontains=q)

    tr = parse_time_range(request)
    qs = qs.filter(created_at__gte=tr["since"], created_at__lte=tr["until"])
    qs = qs.order_by("-created_at")[:50000]

    headers = ["Время", "Организация", "Критичность", "Статус",
               "Правило", "Актив", "IP", "Пользователь",
               "Событий", "Комментарий"]

    def rows():
        for a in qs.iterator():
            yield [
                a.created_at.strftime("%d.%m.%Y %H:%M:%S"),
                a.organization.name,
                a.get_severity_display(),
                a.get_status_display(),
                a.rule.name if a.rule else "",
                a.asset.name if a.asset else "",
                str(a.subject_ip or ""),
                a.subject_user or "",
                a.evidence_count,
                (a.note or "")[:500],
            ]

    return dispatch_export(request, "alerts", "Оповещения", headers, rows())
