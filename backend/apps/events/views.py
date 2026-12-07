# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

import math

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.http import Http404
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from apps.ai.panel import ai_panel
from apps.tenancy.permissions import require_perm

from apps.assets.models import Asset
from apps.integrations.models import Integration
from apps.sources.models import Source
from siem_core.time_range import parse as parse_time_range
from .store import EventStore

OUTCOME_OPTIONS = [("success", "success"), ("failure", "failure")]


def _org_ids(request, filter_orgs=None):
    if request.all_orgs:
        ids = [o.id for o in request.available_organizations]
        if filter_orgs:
            ids = [i for i in ids if str(i) in filter_orgs]
        return ids
    if request.organization:
        return [request.organization.id]
    return []


def _parse_filters(request):
    tr = parse_time_range(request)
    g = request.GET
    return {
        "q":    g.get("q", "").strip(),
        "ip":   g.get("ip", "").strip(),
        "path": g.get("path", "").strip(),
        "user": g.get("user", "").strip(),
        "asset_id":  g.get("asset_id", "").strip(),
        "source_id": g.get("source_id", "").strip(),
        "method":    g.getlist("method"),
        "status":    g.getlist("status"),
        "country":   g.getlist("country"),
        "outcome":   g.getlist("outcome"),
        "organization": g.getlist("organization"),
        "range": tr["range"], "from_ms": tr["from_ms"], "to_ms": tr["to_ms"],
        "refresh": tr["refresh"], "since": tr["since"], "until": tr["until"],
    }


def _page_range(cur, total):
    if total <= 7:
        return list(range(1, total + 1))
    pages = sorted({1, total, cur, *[cur + d for d in (-2, -1, 1, 2) if 1 <= cur + d <= total]})
    out, prev = [], 0
    for p in pages:
        if prev and p - prev > 1:
            out.append("...")
        out.append(p)
        prev = p
    return out


def _decorate(events, org_ids, orgs_map):
    """Имена организации, актива, источника и интеграции для строк таблицы."""
    a_ids = {e["asset_id"] for e in events if e["asset_id"]}
    s_ids = {e["source_id"] for e in events if e["source_id"]}
    i_ids = {e["data"].get("integration_id") for e in events
             if isinstance(e["data"].get("integration_id"), int)}
    assets = dict(Asset.objects.filter(id__in=a_ids, organization_id__in=org_ids)
                  .values_list("id", "name"))
    sources = dict(Source.objects.filter(id__in=s_ids, organization_id__in=org_ids)
                   .values_list("id", "name"))
    integ = dict(Integration.objects.filter(id__in=i_ids, organization_id__in=org_ids)
                 .values_list("id", "name"))
    for e in events:
        e["asset_name"] = assets.get(e["asset_id"], "")
        e["source_name"] = sources.get(e["source_id"], "")
        e["integration_name"] = integ.get(e["data"].get("integration_id"), "")
        o = orgs_map.get(e["organization_id"])
        e["organization_name"] = o.name if o else "—"
    return events


@login_required
def event_search(request):
    filters = _parse_filters(request)
    org_ids = _org_ids(request, filter_orgs=filters["organization"])
    try:
        page = max(1, int(request.GET.get("page", 1)))
    except ValueError:
        page = 1
    limit = 50
    offset = (page - 1) * limit

    events, total = EventStore().search(org_ids, filters, limit=limit, offset=offset)
    _decorate(events, org_ids, {o.id: o for o in request.available_organizations})

    shown = {k: v for k, v in filters.items() if k not in ("since", "until", "organization")}
    return render(request, "events/list.html", {
        "events": events,
        "total": total,
        "page": page,
        "has_next": offset + limit < total,
        "page_range": _page_range(page, max(1, math.ceil(total / limit))),
        "filters": shown,
        "assets": Asset.objects.filter(organization_id__in=org_ids).order_by("name"),
        "sources": Source.objects.filter(organization_id__in=org_ids).order_by("name"),
        "outcome_options": OUTCOME_OPTIONS,
    })


@login_required
def event_detail(request, pk):
    org_ids = _org_ids(request)
    event = EventStore().get(org_ids, pk)
    if not event:
        raise Http404("Событие не найдено")
    asset = (Asset.objects.filter(id=event["asset_id"], organization_id__in=org_ids).first()
             if event["asset_id"] else None)
    source = (Source.objects.filter(id=event["source_id"], organization_id__in=org_ids).first()
              if event["source_id"] else None)
    iid = event["data"].get("integration_id")
    integration = (Integration.objects.filter(id=iid, organization_id__in=org_ids).first()
                   if isinstance(iid, int) else None)
    return render(request, "events/detail.html", {
        **ai_panel(request, event["organization_id"], "event", event["id"]),
        "event": event, "asset": asset, "source": source, "integration": integration})


@login_required
@require_perm("view_ai")
@require_POST
def event_ai_enrich(request, pk):
    """ИИ-объяснение события. Профиль: привязка к источнику, затем к задаче
    «Обогащение события», затем профиль организации по умолчанию."""
    from apps.accounts.models import Organization
    from apps.ai.enqueue import enqueue
    from apps.ai.panel import ai_response
    event = EventStore().get(_org_ids(request), pk)
    if not event:
        raise Http404("Событие не найдено")
    org = Organization.objects.get(id=event["organization_id"])
    job, err = enqueue(organization=org, task_kind="enrich_event",
                       object_type="event", object_id=event["id"],
                       payload={"event": event["data"]}, source_id=event["source_id"])
    return ai_response(request, job, err, f"/events/{pk}/")
