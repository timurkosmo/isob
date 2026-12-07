# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from functools import reduce
from operator import or_

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Max, Q
from django.shortcuts import render, get_object_or_404, redirect
from django.utils import timezone
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.http import require_POST

from apps.accounts.scopes import filter_assets
from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped, resolve_target_org
from siem_core.pagination import paginate
from .models import Asset, AssetGroup

INTEG_OPTIONS = [("yes", "Есть"), ("no", "Нет"), ("problem", "С проблемами")]
INTEG_FILTERS = {
    "yes":     Q(integrations_total__gt=0),
    "no":      Q(integrations_total=0),
    "problem": Q(integrations_bad__gt=0),
}


def _visible_assets(request):
    """Активы организации с учётом ограничения участника по активам и группам."""
    qs = scoped(Asset, request)
    if not request.all_orgs and request.membership:
        qs = filter_assets(qs, request.membership, request.organization)
    return qs


def _with_integrations(qs):
    """Счётчики интеграций актива для списка."""
    return qs.annotate(
        integrations_total=Count("integrations", distinct=True),
        integrations_on=Count("integrations",
                              filter=Q(integrations__enabled=True), distinct=True),
        integrations_bad=Count("integrations",
                               filter=Q(integrations__enabled=True) & ~Q(integrations__state="ok"),
                               distinct=True),
        integrations_last=Max("integrations__last_event_at"),
    )


def _back(request, fallback):
    """Возврат на страницу, с которой пришёл запрос (только свой хост)."""
    nxt = request.POST.get("next") or request.META.get("HTTP_REFERER") or ""
    if nxt and url_has_allowed_host_and_scheme(
            nxt, allowed_hosts={request.get_host()}, require_https=request.is_secure()):
        return redirect(nxt)
    return redirect(fallback)


@login_required
def asset_list(request):
    qs = _visible_assets(request).select_related("organization", "group")

    f = {
        "q":      request.GET.get("q", ""),
        "kind":   request.GET.getlist("kind"),
        "env":    request.GET.getlist("env"),
        "status": request.GET.getlist("status"),
        "group":  request.GET.getlist("group"),
        "tag":    request.GET.getlist("tag"),
        "integ":  request.GET.getlist("integ"),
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

    all_tags = set()
    for tags in qs.values_list("tags", flat=True)[:2000]:
        all_tags.update(tags or [])

    qs = _with_integrations(qs)
    parts = [INTEG_FILTERS[x] for x in f["integ"] if x in INTEG_FILTERS]
    if parts:
        qs = qs.filter(reduce(or_, parts))

    page_obj = paginate(request, qs.order_by("-criticality", "name", "id"), per_page=50)

    return render(request, "assets/list.html", {
        "page_obj": page_obj,
        "assets":   page_obj.object_list,
        "filters":  f,
        "groups":   scoped(AssetGroup, request).order_by("name"),
        "tags":     sorted(all_tags),
        "kinds":    Asset.Kind.choices,
        "envs":     Asset.Env.choices,
        "statuses": Asset.Status.choices,
        "integ_options": INTEG_OPTIONS,
    })


@login_required
def asset_detail(request, pk):
    from datetime import timedelta
    from django.db import connection
    from apps.alerts.models import Alert
    from apps.integrations.models import Integration

    asset = get_object_or_404(
        _visible_assets(request).select_related("group", "organization"), pk=pk)

    integrations = (Integration.objects.for_org(asset.organization)
                    .filter(asset=asset)
                    .select_related("source").order_by("name"))

    last_alerts = (Alert.objects.for_org(asset.organization)
                   .filter(asset=asset)
                   .select_related("rule")
                   .order_by("-created_at", "-id")[:10])

    events_24h = 0
    try:
        with connection.cursor() as cur:
            cur.execute(
                "SELECT count(*) FROM raw_events "
                "WHERE organization_id = %s AND asset_id = %s AND ts >= %s",
                [asset.organization_id, asset.id, timezone.now() - timedelta(hours=24)])
            events_24h = cur.fetchone()[0]
    except Exception:
        pass

    return render(request, "assets/detail.html", {
        "asset":        asset,
        "integrations": integrations,
        "last_alerts":  last_alerts,
        "events_24h":   events_24h,
        "statuses":     Asset.Status.choices,
    })


@login_required
@require_perm("manage_assets")
def asset_create(request):
    groups = (AssetGroup.objects.filter(organization=request.organization).order_by("name")
              if request.organization else AssetGroup.objects.none())
    if request.method == "POST":
        target_org = resolve_target_org(request)
        if not target_org:
            messages.error(request, "Выберите организацию")
            return redirect("assets:create")
        group_id = request.POST.get("group") or None
        if group_id and not AssetGroup.objects.filter(organization=target_org, pk=group_id).exists():
            group_id = None     # группа чужой организации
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
            group_id=group_id,
        )
        return redirect("assets:detail", pk=a.pk)
    return render(request, "assets/form.html", {"groups": groups})


@login_required
@require_perm("manage_assets")
@require_POST
def asset_set_status(request, pk):
    from .status import set_assets_status
    a = get_object_or_404(_visible_assets(request), pk=pk)
    new = request.POST.get("status", "")
    if new not in dict(Asset.Status.choices):
        messages.error(request, "Неизвестный статус")
        return redirect("assets:detail", pk=pk)
    if new == a.status:
        messages.info(request, "Статус не изменился")
        return _back(request, "assets:list")
    old = a.get_status_display()
    _, off, on = set_assets_status(Asset.objects.filter(pk=a.pk), new)
    label = dict(Asset.Status.choices)[new]
    if new == Asset.Status.DISABLED:
        messages.success(request, f"Актив «{a.name}» отключён. Выключено интеграций: {off}.")
    else:
        extra = f" Включено интеграций: {on}." if on else ""
        messages.success(request, f"Статус актива «{a.name}»: {old} → {label}.{extra}")
    return _back(request, "assets:list")


@login_required
@require_perm("manage_assets")
@require_POST
def asset_bulk_status(request):
    from .status import set_assets_status
    ids = [int(x) for x in request.POST.getlist("asset_ids") if x.isdigit()]
    new = request.POST.get("status", "")
    if not ids or new not in dict(Asset.Status.choices):
        messages.error(request, "Не выбраны активы или статус")
        return _back(request, "assets:list")
    n, off, on = set_assets_status(_visible_assets(request).filter(id__in=ids), new)
    msg = f"Статус «{dict(Asset.Status.choices)[new]}» установлен для активов: {n}."
    if off: msg += f" Выключено интеграций: {off}."
    if on:  msg += f" Включено интеграций: {on}."
    messages.success(request, msg)
    return _back(request, "assets:list")
