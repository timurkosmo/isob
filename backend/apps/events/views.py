# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib.auth.decorators import login_required
from django.http import Http404
from django.shortcuts import render

from apps.assets.models import Asset
from apps.sources.models import Source
from siem_core.time_range import parse as parse_time_range
from .store import EventStore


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
    f = {
        "q":    request.GET.get("q","").strip(),
        "ip":   request.GET.get("ip","").strip(),
        "path": request.GET.get("path","").strip(),
        "asset_id":  request.GET.get("asset_id","").strip(),
        "source_id": request.GET.get("source_id","").strip(),
        "method":    request.GET.getlist("method"),
        "status":    request.GET.getlist("status"),
        "country":   request.GET.getlist("country"),
        "organization": request.GET.getlist("organization"),
        "range":   tr["range"],
        "from_ms": tr["from_ms"],
        "to_ms":   tr["to_ms"],
        "refresh": tr["refresh"],
    }
    f["since"] = tr["since"]
    f["until"] = tr["until"]
    return f


@login_required
def event_search(request):
    filters = _parse_filters(request)
    store   = EventStore()
    org_ids = _org_ids(request, filter_orgs=filters.get("organization"))

    try:
        page = max(1, int(request.GET.get("page", 1)))
    except ValueError:
        page = 1
    limit = 50
    offset = (page - 1) * limit

    events, total = store.search(org_ids, filters, limit=limit, offset=offset)

    assets  = Asset.objects.filter(organization_id__in=org_ids).order_by("name")
    sources = Source.objects.filter(organization_id__in=org_ids).order_by("name")

    orgs_map = {o.id: o for o in request.available_organizations}
    if request.all_orgs:
        for e in events:
            e["organization_name"] = (
                orgs_map.get(e["organization_id"]).name
                if orgs_map.get(e["organization_id"]) else "—")

    import math
    total_pages = max(1, math.ceil(total / limit))
    def _range(cur, total):
        if total <= 7:
            return list(range(1, total + 1))
        out = {1, total, cur}
        for d in (-2, -1, 1, 2):
            p = cur + d
            if 1 <= p <= total:
                out.add(p)
        sorted_pages = sorted(out)
        result = []
        prev = 0
        for p in sorted_pages:
            if prev and p - prev > 1:
                result.append("...")
            result.append(p)
            prev = p
        return result
    page_range = _range(page, total_pages)

    return render(request, "events/list.html", {
        "events":   events,
        "total":    total,
        "page":     page,
        "has_next": offset + limit < total,
        "page_range": page_range,
        "filters": {
            "q":         filters["q"],
            "ip":        filters["ip"],
            "path":      filters["path"],
            "asset_id":  filters["asset_id"],
            "source_id": filters["source_id"],
            "method":    filters["method"],
            "status":    filters["status"],
            "country":   filters["country"],
            "range":     filters["range"],
            "from_ms":   filters["from_ms"],
            "to_ms":     filters["to_ms"],
            "refresh":   filters["refresh"],
        },
        "assets":    assets,
        "sources":   sources,
    })


@login_required
def event_detail(request, pk):
    org_ids = _org_ids(request)
    event = EventStore().get(org_ids, pk)
    if not event:
        raise Http404("Событие не найдено")
    asset = (Asset.objects.filter(id=event["asset_id"],
                                  organization_id__in=org_ids).first()
             if event["asset_id"] else None)
    source = (Source.objects.filter(id=event["source_id"],
                                    organization_id__in=org_ids).first()
              if event["source_id"] else None)
    return render(request, "events/detail.html",
                  {"event": event, "asset": asset, "source": source})
