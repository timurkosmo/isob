# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, get_object_or_404, redirect

from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped
from apps.accounts.scopes import filter_assets
from siem_core.pagination import paginate
from .models import Asset, AssetGroup


@login_required
def asset_list(request):
    qs = scoped(Asset, request).select_related("organization", "group")
    if not request.all_orgs and request.membership:
        qs = filter_assets(qs, request.membership, request.organization)

    f = {
        "q":      request.GET.get("q", ""),
        "kind":   request.GET.getlist("kind"),
        "env":    request.GET.getlist("env"),
        "status": request.GET.getlist("status"),
        "group":  request.GET.getlist("group"),
        "tag":    request.GET.getlist("tag"),
        "organization": request.GET.getlist("organization"),
    }
    if f["q"]:      qs = qs.filter(name__icontains=f["q"])
    if f["kind"]:   qs = qs.filter(kind__in=f["kind"])
    if f["env"]:    qs = qs.filter(environment__in=f["env"])
    if f["status"]: qs = qs.filter(status__in=f["status"])
    if f["organization"]: qs = qs.filter(organization_id__in=f["organization"])
    if f["group"]:  qs = qs.filter(group__slug__in=f["group"])
    for t in f["tag"]:
        qs = qs.filter(tags__contains=[t])

    groups = scoped(AssetGroup, request).order_by("name")
    all_tags = set()
    for a in qs.values_list("tags", flat=True)[:2000]:
        for t in (a or []):
            all_tags.add(t)

    qs = qs.order_by("-criticality", "name")
    page_obj = paginate(request, qs, per_page=50)

    return render(request, "assets/list.html", {
        "page_obj": page_obj,
        "assets":   page_obj.object_list,
        "filters":  f,
        "groups":   groups,
        "tags":     sorted(all_tags),
        "kinds":    Asset.Kind.choices,
        "envs":     Asset.Env.choices,
        "statuses": Asset.Status.choices,
    })


@login_required
def asset_detail(request, pk):
    from apps.integrations.models import Integration
    from apps.alerts.models import Alert
    from datetime import timedelta
    from django.utils import timezone
    from django.db import connection

    qs = scoped(Asset, request).select_related("group", "organization")
    asset = get_object_or_404(qs, pk=pk)

    integrations = (Integration.objects.for_org(asset.organization)
                    .filter(asset=asset)
                    .select_related("source").order_by("name"))

    last_alerts = (Alert.objects.for_org(asset.organization)
                   .filter(asset=asset)
                   .select_related("rule")
                   .order_by("-created_at")[:10])

    events_24h = 0
    try:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT count(*) FROM raw_events "
                "WHERE asset_id = %s AND ts >= %s",
                [asset.id, timezone.now() - timedelta(hours=24)])
            events_24h = cur.fetchone()[0]
    except Exception:
        pass

    return render(request, "assets/detail.html", {
        "asset":        asset,
        "integrations": integrations,
        "last_alerts":  last_alerts,
        "events_24h":   events_24h,
    })


@login_required
@require_perm("manage_assets")
def asset_create(request):
    from apps.tenancy.scoping import resolve_target_org
    groups = AssetGroup.objects.filter(
        organization=request.organization).order_by("name")              if request.organization else AssetGroup.objects.none()
    if request.method == "POST":
        target_org = resolve_target_org(request)
        if not target_org:
            messages.error(request, "Выберите организацию")
            return redirect("assets:create")
        a = Asset.objects.create(
            organization=target_org,
            name=request.POST["name"],
            kind=request.POST.get("kind", "service"),
            environment=request.POST.get("environment", "prod"),
            criticality=int(request.POST.get("criticality", 3)),
            owner=request.POST.get("owner", ""),
            description=request.POST.get("description", ""),
            domains=[d.strip() for d in request.POST.get("domains", "").split(",") if d.strip()],
            tags=[t.strip() for t in request.POST.get("tags", "").split(",") if t.strip()],
            group_id=(request.POST.get("group") or None),
        )
        return redirect("assets:detail", pk=a.pk)
    return render(request, "assets/form.html", {"groups": groups})
