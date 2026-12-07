# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

import json
from django.contrib.auth.decorators import login_required
from django.shortcuts import render

from apps.tenancy.scoping import scoped
from apps.alerts.models import Alert
from apps.incidents.models import Incident
from apps.integrations.models import Integration
from apps.assets.models import Asset
from apps.events.store import EventStore
from siem_core.time_range import parse as parse_time_range


def _org_ids(request):
    if request.all_orgs:
        return [o.id for o in request.available_organizations]
    if request.organization:
        return [request.organization.id]
    return []


@login_required
def dashboard(request):
    if not request.organization and not request.all_orgs:
        return render(request, "dashboard/no_org.html")

    tr = parse_time_range(request)
    severity = request.GET.get("severity", "")

    alerts = scoped(Alert, request).filter(created_at__gte=tr["since"],
                                            created_at__lte=tr["until"])
    if severity:
        alerts = alerts.filter(severity=severity)

    incidents    = scoped(Incident, request)
    integrations = scoped(Integration, request)
    assets       = scoped(Asset, request).exclude(status="disabled")

    org_ids = _org_ids(request)
    store = EventStore()
    histogram = store.histogram(org_ids,
                                 {"since": tr["since"], "until": tr["until"]},
                                 buckets=48) if org_ids else []
    max_n = max((b["n"] for b in histogram), default=0)
    facets = store.facets(org_ids,
                          {"since": tr["since"], "until": tr["until"]}) if org_ids else {}
    events_total = sum(b["n"] for b in histogram) if histogram else 0

    # Топ правил по числу срабатываний за период
    from django.db.models import Count
    top_rules = (alerts.exclude(rule__isnull=True)
                        .values("rule_id", "rule__name", "rule__severity")
                        .annotate(cnt=Count("id"))
                        .order_by("-cnt")[:5])

    # Топ активов по числу оповещений за период
    top_assets = (alerts.exclude(asset__isnull=True)
                         .values("asset_id", "asset__name", "asset__kind")
                         .annotate(cnt=Count("id"))
                         .order_by("-cnt")[:5])

    ctx = {
        "filters": {
            "range":   tr["range"],
            "from_ms": tr["from_ms"],
            "to_ms":   tr["to_ms"],
            "refresh": tr["refresh"],
            "severity": severity,
        },
        "cards": {
            "critical": alerts.filter(severity="critical").count(),
            "high":     alerts.filter(severity="high").count(),
            "medium":   alerts.filter(severity="medium").count(),
            "low":      alerts.filter(severity="low").count(),
            "incidents_open": incidents.exclude(status__in=["closed","false"]).count(),
            "incidents_unassigned": incidents.filter(assignee__isnull=True)
                                             .exclude(status__in=["closed","false"]).count(),
            "integrations_problem": integrations.exclude(state="ok").exclude(asset__status="disabled").count(),
            "assets_total": assets.count(),
            "events_total": events_total,
        },
        "histogram":      histogram,
        "histogram_json": json.dumps(histogram, default=str, ensure_ascii=False),
        "max_n":        max_n,
        "facets":       facets,
        "top_rules":    top_rules,
        "top_assets":   top_assets,
        "recent_alerts": (alerts.select_related("rule", "asset", "organization")
                                .order_by("-created_at", "-id")[:20]),
    }
    return render(request, "dashboard/overview.html", ctx)


from django.views.generic import TemplateView

class RobotsView(TemplateView):
    template_name = "robots.txt"
    content_type = "text/plain"



@login_required
def quick_search(request):
    """Умный поиск: по префиксу инцидента, IP, slug правила, имени актива."""
    from django.shortcuts import redirect
    from urllib.parse import urlencode
    q = (request.GET.get("q") or "").strip()
    if not q:
        return redirect("dashboard")

    # Номер инцидента: INC-2026-0042
    if q.upper().startswith("INC-"):
        from apps.incidents.models import Incident
        inc = scoped(Incident, request).filter(number=q.upper()).first()
        if inc:
            return redirect("incidents:detail", pk=inc.pk)

    # Похоже на IP
    import re
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", q):
        return redirect("/events/?" + urlencode({"ip": q}))

    # Пробуем slug правила
    from apps.rules.models import Rule
    r = scoped(Rule, request).filter(slug=q).first()
    if r:
        return redirect("rules:detail", pk=r.pk)

    # Пробуем имя актива
    from apps.assets.models import Asset
    a = scoped(Asset, request).filter(name__iexact=q).first()
    if a:
        return redirect("assets:detail", pk=a.pk)

    # По умолчанию - события с подстрокой
    return redirect("/events/?" + urlencode({"q": q}))


@login_required
def about(request):
    return render(request, "dashboard/about.html")
