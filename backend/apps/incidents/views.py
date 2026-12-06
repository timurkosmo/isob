from datetime import timedelta
# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

import json
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, get_object_or_404, redirect
from django.views.decorators.http import require_POST
from django.utils import timezone

from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped
from apps.accounts.models import User, Membership
from apps.alerts.models import Alert
from apps.assets.models import Asset
from apps.ai.models import AIJob
from apps.notifications.sender import send as notif_send
from siem_core.pagination import paginate

from siem_core.time_range import parse as parse_time_range
from .models import Incident, TimelineEntry


def _incidents_filtered(request, base=None):
    """Общий фильтр списка и выгрузки инцидентов."""
    qs = base if base is not None else scoped(Incident, request)
    qs = qs.select_related("organization", "assignee").prefetch_related("assets")
    f = {
        "q":            request.GET.get("q", ""),
        "status":       request.GET.getlist("status"),
        "priority":     request.GET.getlist("priority"),
        "unassigned":   request.GET.get("unassigned", ""),
        "organization": request.GET.getlist("organization"),
    }
    if f["status"]:       qs = qs.filter(status__in=f["status"])
    if f["priority"]:     qs = qs.filter(priority__in=f["priority"])
    if f["q"]:            qs = qs.filter(title__icontains=f["q"])
    if f["unassigned"] == "1":
        qs = qs.filter(assignee__isnull=True)
    if f["organization"]: qs = qs.filter(organization_id__in=f["organization"])
    tr = parse_time_range(request)
    qs = qs.filter(created_at__gte=tr["since"], created_at__lte=tr["until"])
    f.update(range=tr["range"], from_ms=tr["from_ms"], to_ms=tr["to_ms"], refresh=tr["refresh"])
    return qs, f


# ---------- список ----------

@login_required
def incidents_list(request):
    all_qs = scoped(Incident, request)
    from django.db.models import Count
    breakdown_qs = all_qs.values("status").annotate(n=Count("id"))
    status_breakdown = {row["status"]: row["n"] for row in breakdown_qs}
    status_total = sum(status_breakdown.values()) or 1

    incident_stats = {
        "total":      all_qs.count(),
        "open":       all_qs.exclude(status__in=["closed","false"]).count(),
        "in_work":    all_qs.filter(status__in=["contain","eradicate","recover"]).count(),
        "p1_p2_open": all_qs.filter(priority__in=["p1","p2"])
                             .exclude(status__in=["closed","false"]).count(),
        "unassigned": all_qs.filter(assignee__isnull=True)
                             .exclude(status__in=["closed","false"]).count(),
        "closed_7d":  all_qs.filter(status="closed",
                                     closed_at__gte=timezone.now() - timedelta(days=7)).count(),
    }

    qs, f = _incidents_filtered(request, all_qs)

    sort = request.GET.get("sort", "-created_at")
    allowed_sort = {"created_at","-created_at","priority","-priority",
                    "status","-status","title","-title",
                    "closed_at","-closed_at"}
    if sort not in allowed_sort:
        sort = "-created_at"
    f["sort"] = sort
    page_obj = paginate(request, qs.order_by(sort), per_page=50)
    return render(request, "incidents/list.html", {
        "incident_stats": incident_stats,
        "status_breakdown": status_breakdown,
        "status_total": status_total,
        "page_obj":   page_obj,
        "incidents":  page_obj.object_list,
        "filters":    f,
        "statuses":   Incident.Status.choices,
        "priorities": Incident.Priority.choices,
    })


# ---------- вспомогательное ----------

def _switch_org_if_needed(request, incident):
    """Если открыт режим всех компаний — переключимся на компанию инцидента."""
    if request.all_orgs:
        request.session["org_id"] = incident.organization_id
        request.session["all_orgs"] = False
        request.organization = incident.organization


def _log(incident, kind, author, payload=None, occurred_at=None):
    return TimelineEntry.objects.create(
        organization=incident.organization,
        incident=incident,
        kind=kind,
        author=author,
        occurred_at=occurred_at or timezone.now(),
        payload=payload or {},
    )


def _org_members(organization):
    """Пользователи, которых можно назначить ответственным."""
    return (User.objects.filter(memberships__organization=organization,
                                 is_active=True)
            .distinct().order_by("username"))


# ---------- карточка ----------

@login_required
def incident_detail(request, pk):
    qs = (scoped(Incident, request)
          .select_related("organization", "assignee")
          .prefetch_related("assets", "timeline"))
    inc = get_object_or_404(qs, pk=pk)

    # Таймлайн по убыванию времени
    timeline = (inc.timeline
                .select_related("author")
                .order_by("-occurred_at"))

    # Привязанные оповещения — через payload записей таймлайна kind=alert
    alert_ids = [t.payload.get("alert_id") for t in timeline
                 if t.kind == "alert" and t.payload.get("alert_id")]
    linked_alerts = (Alert.objects.filter(id__in=alert_ids,
                                          organization=inc.organization)
                                  .select_related("rule", "asset"))
    linked_alerts_map = {a.id: a for a in linked_alerts}

    # Активы организации (для привязки)
    org_assets = Asset.objects.for_org(inc.organization).order_by("name")

    # Пользователи для назначения
    members = _org_members(inc.organization)

    # Оповещения той же организации, ещё не привязанные — для привязки через форму
    linkable_alerts = list(Alert.objects.for_org(inc.organization)
                                     .exclude(id__in=alert_ids)
                                     .select_related("rule")
                                     .order_by("-created_at")[:200])

    SEV_RU = {"critical":"Крит.","high":"Высок.","medium":"Средн.","low":"Низк."}
    linkable_alerts_json = json.dumps([{
        "id": a.id,
        "ts": a.created_at.strftime("%d.%m %H:%M"),
        "rule": a.rule.name if a.rule else "—",
        "subject": str(a.subject_ip or a.subject_user or "—"),
        "severity": a.severity,
        "severity_label": SEV_RU.get(a.severity, a.severity),
    } for a in linkable_alerts], ensure_ascii=False)

    # AI-задания по этому инциденту
    ai_jobs = AIJob.objects.filter(organization=inc.organization,
                                   object_type="incident",
                                   object_id=inc.id).order_by("-created_at")[:5]

    return render(request, "incidents/detail.html", {
        "incident":        inc,
        "timeline":        timeline,
        "linked_alerts_map": linked_alerts_map,
        "org_assets":      org_assets,
        "members":         members,
        "linkable_alerts": linkable_alerts,
        "linkable_alerts_json": linkable_alerts_json,
        "ai_jobs":         ai_jobs,
        "statuses":        Incident.Status.choices,
        "priorities":      Incident.Priority.choices,
    })


# ---------- редактирование основных полей ----------

@login_required
@require_perm("handle_incidents")
def incident_edit(request, pk):
    inc = get_object_or_404(scoped(Incident, request), pk=pk)
    _switch_org_if_needed(request, inc)

    if request.method == "POST":
        new_title = request.POST.get("title", "").strip()
        new_desc  = request.POST.get("description", "").strip()
        new_cat   = request.POST.get("category", "").strip()
        asset_ids = [int(x) for x in request.POST.getlist("assets") if x.isdigit()]

        changes = []
        if new_title and new_title != inc.title:
            changes.append(f"название: «{inc.title}» → «{new_title}»")
            inc.title = new_title
        if new_desc != inc.description:
            changes.append("описание изменено")
            inc.description = new_desc
        if new_cat != inc.category:
            changes.append(f"категория: «{inc.category}» → «{new_cat}»")
            inc.category = new_cat
        inc.save()

        new_assets = set(asset_ids)
        old_assets = set(inc.assets.values_list("id", flat=True))
        if new_assets != old_assets:
            inc.assets.set(Asset.objects.for_org(inc.organization)
                                        .filter(id__in=new_assets))
            changes.append("состав активов изменён")

        if changes:
            _log(inc, TimelineEntry.Kind.ACTION, request.user,
                 {"changes": changes})
            messages.success(request, "Сохранено: " + "; ".join(changes))
        else:
            messages.info(request, "Изменений нет")
        return redirect("incidents:detail", pk=inc.pk)

    org_assets = Asset.objects.for_org(inc.organization).order_by("name")
    selected_assets = set(inc.assets.values_list("id", flat=True))
    return render(request, "incidents/edit.html", {
        "incident": inc,
        "org_assets": org_assets,
        "selected_assets": selected_assets,
    })


# ---------- смена статуса ----------

@login_required
@require_perm("handle_incidents")
@require_POST
def incident_status(request, pk):
    inc = get_object_or_404(scoped(Incident, request), pk=pk)
    _switch_org_if_needed(request, inc)
    new_status = request.POST.get("status")
    valid = {s for s, _ in Incident.Status.choices}
    if new_status not in valid:
        messages.error(request, "Неизвестный статус")
        return redirect("incidents:detail", pk=inc.pk)
    if new_status == inc.status:
        messages.info(request, "Статус не изменился")
        return redirect("incidents:detail", pk=inc.pk)

    old_display = inc.get_status_display()
    inc.status = new_status
    if new_status in ("closed", "false"):
        inc.closed_at = timezone.now()
    inc.save(update_fields=["status", "closed_at"])

    _log(inc, TimelineEntry.Kind.STATUS, request.user,
         {"from": old_display, "to": inc.get_status_display()})

    # Отправим уведомление
    try:
        notif_send(
            organization=inc.organization,
            event_kind="incident",
            subject=f"Инцидент {inc.number}: смена статуса",
            body=(f"Инцидент «{inc.title}»\n"
                  f"Статус: {old_display} → {inc.get_status_display()}\n"
                  f"Приоритет: {inc.get_priority_display()}\n"
                  f"Время: {timezone.now():%d.%m.%Y %H:%M}"),
            severity=_severity_from_priority(inc.priority),
            object_type="incident",
            object_id=inc.id,
            data=_incident_data(inc),
        )
    except Exception:
        pass

    messages.success(request, f"Статус: {inc.get_status_display()}")
    return redirect("incidents:detail", pk=inc.pk)


# ---------- назначение ответственного ----------

@login_required
@require_perm("handle_incidents")
@require_POST
def incident_assign(request, pk):
    inc = get_object_or_404(scoped(Incident, request), pk=pk)
    _switch_org_if_needed(request, inc)
    user_id = request.POST.get("user_id")

    if user_id == "me":
        user = request.user
    elif user_id in ("", "0"):
        user = None
    else:
        user = _org_members(inc.organization).filter(id=user_id).first()
        if not user:
            messages.error(request, "Этот пользователь не состоит в компании")
            return redirect("incidents:detail", pk=inc.pk)

    if inc.assignee == user:
        messages.info(request, "Ответственный не изменился")
        return redirect("incidents:detail", pk=inc.pk)

    old_name = inc.assignee.username if inc.assignee else "—"
    new_name = user.username if user else "—"
    inc.assignee = user
    inc.save(update_fields=["assignee"])

    _log(inc, TimelineEntry.Kind.ASSIGN, request.user,
         {"from": old_name, "to": new_name})
    messages.success(request, f"Назначен: {new_name}")
    return redirect("incidents:detail", pk=inc.pk)


# ---------- приоритет ----------

@login_required
@require_perm("handle_incidents")
@require_POST
def incident_priority(request, pk):
    inc = get_object_or_404(scoped(Incident, request), pk=pk)
    _switch_org_if_needed(request, inc)
    new_pri = request.POST.get("priority")
    valid = {p for p, _ in Incident.Priority.choices}
    if new_pri not in valid or new_pri == inc.priority:
        return redirect("incidents:detail", pk=inc.pk)

    old = inc.get_priority_display()
    inc.priority = new_pri
    inc.save(update_fields=["priority"])
    _log(inc, TimelineEntry.Kind.PRIORITY, request.user,
         {"from": old, "to": inc.get_priority_display()})
    messages.success(request, f"Приоритет: {inc.get_priority_display()}")
    return redirect("incidents:detail", pk=inc.pk)


# ---------- комментарий ----------

@login_required
@require_perm("handle_incidents")
@require_POST
def incident_comment(request, pk):
    inc = get_object_or_404(scoped(Incident, request), pk=pk)
    _switch_org_if_needed(request, inc)
    text = request.POST.get("text", "").strip()
    if not text:
        messages.error(request, "Пустой комментарий")
        return redirect("incidents:detail", pk=inc.pk)
    _log(inc, TimelineEntry.Kind.COMMENT, request.user, {"text": text})
    messages.success(request, "Комментарий добавлен")
    return redirect("incidents:detail", pk=inc.pk)


# ---------- связать / отвязать оповещение ----------

@login_required
@require_perm("handle_incidents")
@require_POST
def incident_link_alert(request, pk):
    """Массовая привязка оповещений к инциденту."""
    inc = get_object_or_404(scoped(Incident, request), pk=pk)
    _switch_org_if_needed(request, inc)

    raw_ids = request.POST.getlist("alert_ids")
    ids = []
    for s in raw_ids:
        try:
            ids.append(int(s))
        except (ValueError, TypeError):
            pass

    if not ids:
        messages.error(request, "Не выбрано ни одного оповещения")
        return redirect("incidents:detail", pk=inc.pk)

    already_linked = set(
        inc.timeline.filter(kind="alert",
                             payload__alert_id__in=ids)
           .values_list("payload__alert_id", flat=True))

    to_link = Alert.objects.for_org(inc.organization).filter(id__in=ids)
    linked = 0
    for alert in to_link:
        if alert.id in already_linked:
            continue
        _log(inc, TimelineEntry.Kind.ALERT, request.user,
             {"alert_id": alert.id,
              "rule": alert.rule.name if alert.rule else "",
              "severity": alert.severity,
              "subject_ip": str(alert.subject_ip or "")},
             occurred_at=alert.created_at)
        alert.status = Alert.Status.IN_INCIDENT
        alert.save(update_fields=["status"])
        if alert.asset and not inc.assets.filter(id=alert.asset_id).exists():
            inc.assets.add(alert.asset)
        linked += 1

    if linked:
        messages.success(request, f"Привязано оповещений: {linked}")
    else:
        messages.info(request, "Все выбранные оповещения уже были связаны")
    return redirect("incidents:detail", pk=inc.pk)


@login_required
@require_perm("handle_incidents")
@require_POST
def incident_unlink_alert(request, pk):
    inc = get_object_or_404(scoped(Incident, request), pk=pk)
    _switch_org_if_needed(request, inc)
    alert_id = int(request.POST.get("alert_id") or 0)
    deleted, _ = inc.timeline.filter(kind="alert",
                                      payload__alert_id=alert_id).delete()
    if deleted:
        _log(inc, TimelineEntry.Kind.UNLINK, request.user,
             {"alert_id": alert_id})
        messages.success(request, f"Оповещение #{alert_id} отвязано")
    return redirect("incidents:detail", pk=inc.pk)


# ---------- закрытие ----------

@login_required
@require_perm("close_incidents")
@require_POST
def incident_close(request, pk):
    inc = get_object_or_404(scoped(Incident, request), pk=pk)
    _switch_org_if_needed(request, inc)
    reason  = request.POST.get("close_reason", "confirmed")
    comment = request.POST.get("close_comment", "").strip()
    status  = Incident.Status.FALSE if reason == "false" \
              else Incident.Status.CLOSED

    inc.status = status
    inc.close_reason = reason
    inc.close_comment = comment
    inc.closed_at = timezone.now()
    inc.save()

    _log(inc, TimelineEntry.Kind.CLOSE, request.user,
         {"reason": reason, "comment": comment})

    try:
        notif_send(
            organization=inc.organization,
            event_kind="incident",
            subject=f"Инцидент {inc.number}: закрыт ({reason})",
            body=(f"Инцидент «{inc.title}» закрыт.\n"
                  f"Итог: {inc.get_status_display()}\n"
                  f"Причина: {reason}\n"
                  f"Комментарий: {comment or '—'}"),
            severity=_severity_from_priority(inc.priority),
            object_type="incident",
            object_id=inc.id,
            data=_incident_data(inc),
        )
    except Exception:
        pass

    messages.success(request, f"Инцидент закрыт как «{inc.get_status_display()}»")
    return redirect("incidents:detail", pk=inc.pk)


@login_required
@require_perm("handle_incidents")
@require_POST
def incident_reopen(request, pk):
    inc = get_object_or_404(scoped(Incident, request), pk=pk)
    _switch_org_if_needed(request, inc)
    inc.status = Incident.Status.ANALYSIS
    inc.closed_at = None
    inc.close_reason = ""
    inc.close_comment = ""
    inc.save()
    _log(inc, TimelineEntry.Kind.ACTION, request.user,
         {"text": "Инцидент переоткрыт"})
    messages.success(request, "Инцидент переоткрыт")
    return redirect("incidents:detail", pk=inc.pk)


# ---------- AI-сводка ----------

@login_required
@require_perm("view_ai")
@require_POST
def incident_ai_summary(request, pk):
    inc = get_object_or_404(scoped(Incident, request), pk=pk)
    _switch_org_if_needed(request, inc)

    from apps.alerts.models import Alert
    from apps.ai.resolver import resolve_profile
    from apps.ai.models import AIProfile

    alert_ids = list(inc.timeline.filter(kind="alert")
                        .values_list("payload__alert_id", flat=True))
    alert_ids = [a for a in alert_ids if a]

    profile = resolve_profile(inc.organization,
                              AIProfile.TaskKind.SUMMARIZE_INCIDENT)
    if profile is None:
        messages.error(request,
            "Не настроен ИИ-профиль для задачи «Сводка инцидента». "
            "Откройте раздел «ИИ-аналитика → Профили».")
        return redirect("incidents:detail", pk=inc.pk)

    AIJob.objects.create(
        organization=inc.organization,
        type="summarize_incident",
        object_type="incident",
        object_id=inc.id,
        status=AIJob.Status.QUEUED,
        profile=profile,
        payload={"incident_id": inc.id, "alert_ids": alert_ids},
    )
    _log(inc, TimelineEntry.Kind.AI, request.user,
         {"text": f"Запущено задание на сводку через профиль «{profile.name}»"})
    messages.success(request,
        f"Сводка поставлена в очередь (профиль: {profile.name})")
    return redirect("incidents:detail", pk=inc.pk)


# ---------- создание из оповещения ----------

@login_required
@require_perm("handle_incidents")
def incident_create_from_alert(request, alert_pk):
    alert = get_object_or_404(scoped(Alert, request), pk=alert_pk)
    if request.all_orgs:
        request.session["org_id"] = alert.organization_id
        request.session["all_orgs"] = False
        request.organization = alert.organization

    from .numbering import next_number
    number = next_number(alert.organization)

    priority = _priority_from_severity(alert.severity)
    title_default = (f"Оповещение: {alert.rule.name}"
                     if alert.rule else "Инцидент из оповещения")

    if request.method == "POST":
        title = request.POST.get("title", "").strip() or title_default
        inc = Incident.objects.create(
            organization=alert.organization,
            number=number,
            title=title,
            description=request.POST.get("description", "").strip(),
            category=request.POST.get("category", "").strip(),
            status=Incident.Status.ANALYSIS,
            priority=request.POST.get("priority", priority),
            assignee=(request.user
                      if request.POST.get("assign_me") == "on" else None),
        )
        if alert.asset:
            inc.assets.add(alert.asset)
        _log(inc, TimelineEntry.Kind.ACTION, request.user,
             {"text": f"Инцидент создан из оповещения #{alert.id}"})
        _log(inc, TimelineEntry.Kind.ALERT, request.user,
             {"alert_id": alert.id,
              "rule": alert.rule.name if alert.rule else "",
              "severity": alert.severity,
              "subject_ip": str(alert.subject_ip or "")},
             occurred_at=alert.created_at)
        alert.status = Alert.Status.IN_INCIDENT
        alert.save(update_fields=["status"])

        try:
            notif_send(
                organization=inc.organization,
                event_kind="incident",
                subject=f"Создан инцидент {inc.number}: {inc.title}",
                body=(f"Приоритет: {inc.get_priority_display()}\n"
                      f"Автор: {request.user.username}\n"
                      f"Исходное оповещение: #{alert.id}\n"
                      f"Правило: {alert.rule.name if alert.rule else '—'}"),
                severity=_severity_from_priority(inc.priority),
                object_type="incident",
                object_id=inc.id,
                data=_incident_data(inc),
            )
        except Exception:
            pass

        messages.success(request, f"Создан инцидент {inc.number}")
        return redirect("incidents:detail", pk=inc.pk)

    return render(request, "incidents/create_from_alert.html", {
        "alert":    alert,
        "number":   number,
        "priority": priority,
        "title_default": title_default,
        "priorities": Incident.Priority.choices,
    })


def _priority_from_severity(severity):
    return {"critical": "p1", "high": "p2",
            "medium":   "p3", "low":  "p4"}.get(severity, "p3")


def _severity_from_priority(priority):
    return {"p1": "critical", "p2": "high",
            "p3": "medium",  "p4": "low"}.get(priority, "medium")



@login_required
@require_perm("view_ai")
@require_POST
def incident_ai_triage(request, pk):
    inc = get_object_or_404(scoped(Incident, request), pk=pk)
    _switch_org_if_needed(request, inc)

    from apps.ai.enqueue import enqueue as _ai_enqueue
    from apps.ai.models import AIProfile as _AIProfile

    job, err = _ai_enqueue(
        organization=inc.organization,
        task_kind=_AIProfile.TaskKind.TRIAGE_SUGGEST,
        object_type="incident",
        object_id=inc.id,
        payload={"incident_id": inc.id},
    )
    if err:
        messages.error(request, err)
    else:
        _log(inc, TimelineEntry.Kind.AI, request.user,
             {"text": f"Запущена подсказка реагирования через профиль «{job.profile.name}»"})
        messages.success(request,
            f"Подсказка поставлена в очередь (профиль: {job.profile.name})")
    return redirect("incidents:detail", pk=inc.pk)



@login_required
def incident_print(request, pk):
    qs = (scoped(Incident, request)
          .select_related("organization", "assignee")
          .prefetch_related("assets", "timeline"))
    inc = get_object_or_404(qs, pk=pk)
    timeline = inc.timeline.select_related("author").order_by("-occurred_at")

    alert_ids = [t.payload.get("alert_id") for t in timeline
                 if t.kind == "alert" and t.payload.get("alert_id")]
    linked_alerts = (Alert.objects.filter(id__in=alert_ids,
                                           organization=inc.organization)
                                   .select_related("rule")
                                   .order_by("-created_at"))

    return render(request, "incidents/print.html", {
        "incident": inc,
        "timeline": timeline,
        "linked_alerts": linked_alerts,
        "now": timezone.now(),
    })



from siem_core.exports import dispatch_export


@login_required
def incidents_export(request):
    qs, _ = _incidents_filtered(request)
    qs = qs.order_by("-created_at")[:50000]

    headers = ["Номер", "Название", "Статус", "Приоритет",
               "Категория", "Ответственный", "Активы",
               "Создан", "Закрыт", "Организация"]

    def rows():
        for i in qs.iterator(chunk_size=500):
            yield [
                i.number, i.title,
                i.get_status_display(), i.get_priority_display(),
                i.category or "",
                i.assignee.get_full_name() if i.assignee else "",
                ", ".join(a.name for a in i.assets.all()),
                i.created_at.strftime("%d.%m.%Y %H:%M"),
                i.closed_at.strftime("%d.%m.%Y %H:%M") if i.closed_at else "",
                i.organization.name,
            ]

    return dispatch_export(request, "incidents", "Инциденты", headers, rows())


def _incident_data(inc):
    """Структурированные поля инцидента для webhook."""
    from django.conf import settings
    base = settings.ISOB_BASE_URL.rstrip("/")
    return {"incident": {
        "id": inc.id, "number": inc.number, "title": inc.title,
        "status": inc.status, "priority": inc.priority,
        "assignee": inc.assignee.username if inc.assignee else None,
        "url": f"{base}/incidents/{inc.id}/",
        "api_url": f"{base}/api/v1/incidents/{inc.id}/",
    }}
