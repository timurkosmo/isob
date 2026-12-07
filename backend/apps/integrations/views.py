# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect, get_object_or_404
from django.views.decorators.http import require_POST

from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped
from apps.assets.models import Asset
from apps.sources.models import Source
from siem_core.pagination import paginate
from .models import Integration, _gen_token


@login_required
def integration_list(request):
    qs = (scoped(Integration, request)
          .select_related("asset", "source", "organization"))
    f = {
        "q":            request.GET.get("q", ""),
        "source":       request.GET.getlist("source"),
        "state":        request.GET.getlist("state"),
        "transport":    request.GET.getlist("transport"),
        "organization": request.GET.getlist("organization"),
    }
    if f["q"]:         qs = qs.filter(name__icontains=f["q"])
    if f["source"]:    qs = qs.filter(source_id__in=f["source"])
    if f["state"]:     qs = qs.filter(state__in=f["state"])
    if f["transport"]: qs = qs.filter(transport__in=f["transport"])
    if f["organization"]:
        qs = qs.filter(organization_id__in=f["organization"])
    page_obj = paginate(request, qs.order_by("name"), per_page=50)

    # Варианты для фильтров
    if request.organization:
        source_options = [(str(s.pk), s.name) for s in
                          Source.objects.for_org(request.organization).order_by("name")]
    else:
        source_options = []
    states = Integration.State.choices
    transports = Integration.Transport.choices

    return render(request, "integrations/list.html", {
        "page_obj":        page_obj,
        "integrations":    page_obj.object_list,
        "filters":         f,
        "source_options":  source_options,
        "states":          states,
        "transports":      transports,
    })


@login_required
def integration_detail(request, pk):
    integration = get_object_or_404(
        scoped(Integration, request).select_related("asset", "source"),
        pk=pk)
    return render(request, "integrations/detail.html",
                  {"integration": integration})


@login_required
@require_perm("manage_sources")
def integration_create(request):
    from apps.tenancy.scoping import resolve_target_org
    preselected_asset  = request.GET.get("asset", "")
    preselected_source = request.GET.get("source", "")

    if request.method == "POST":
        target_org = resolve_target_org(request)
        if not target_org:
            messages.error(request, "Выберите организацию")
            return redirect("integrations:create")

        asset  = get_object_or_404(
            Asset.objects.filter(organization=target_org),
            pk=request.POST["asset"])
        source = get_object_or_404(
            Source.objects.filter(organization=target_org),
            pk=request.POST["source"])

        name = request.POST.get("name", "").strip() or f"{asset.name} — {source.name}"
        integration = Integration.objects.create(
            organization=target_org,
            asset=asset,
            source=source,
            name=name,
            transport=request.POST.get("transport", "http_ingest"),
            token=_gen_token(),
            enabled=request.POST.get("enabled") == "on" and asset.status != "disabled",
        )
        messages.success(request, "Интеграция создана")
        return redirect("integrations:detail", pk=integration.pk)

    # Данные для формы
    if request.organization:
        assets  = Asset.objects.for_org(request.organization).order_by("name")
        sources = Source.objects.for_org(request.organization).order_by("name")
    else:
        assets, sources = [], []
    transports = Integration.Transport.choices

    return render(request, "integrations/form.html", {
        "integration":        None,
        "assets":             assets,
        "sources":            sources,
        "transports":         transports,
        "preselected_asset":  preselected_asset,
        "preselected_source": preselected_source,
    })


@login_required
@require_perm("manage_sources")
def integration_edit(request, pk):
    integration = get_object_or_404(scoped(Integration, request), pk=pk)
    if request.method == "POST":
        integration.name = request.POST["name"].strip() or integration.name
        integration.transport = request.POST.get("transport", integration.transport)
        want = request.POST.get("enabled") == "on"
        if want and integration.asset.status == "disabled":
            want = False
            messages.warning(request, "Актив отключён, интеграция оставлена выключенной")
        if want != integration.enabled:
            integration.disabled_by_asset = False
        integration.enabled = want
        integration.save()
        messages.success(request, "Сохранено")
        return redirect("integrations:detail", pk=integration.pk)

    if request.organization:
        assets  = Asset.objects.for_org(request.organization).order_by("name")
        sources = Source.objects.for_org(request.organization).order_by("name")
    else:
        assets, sources = [], []
    transports = Integration.Transport.choices

    return render(request, "integrations/form.html", {
        "integration": integration,
        "assets":      assets,
        "sources":     sources,
        "transports":  transports,
    })


@login_required
@require_perm("manage_sources")
@require_POST
def integration_delete(request, pk):
    integration = get_object_or_404(scoped(Integration, request), pk=pk)
    integration.delete()
    messages.success(request, "Интеграция удалена")
    return redirect("integrations:list")


@login_required
@require_perm("manage_sources")
@require_POST
def integration_toggle(request, pk):
    integration = get_object_or_404(scoped(Integration, request).select_related("asset"), pk=pk)
    if not integration.enabled and integration.asset.status == "disabled":
        messages.error(request, "Актив отключён. Сначала включите актив.")
        return redirect("integrations:detail", pk=integration.pk)
    integration.enabled = not integration.enabled
    integration.disabled_by_asset = False
    integration.save(update_fields=["enabled", "disabled_by_asset"])
    return redirect("integrations:detail", pk=integration.pk)


@login_required
@require_perm("manage_sources")
@require_POST
def integration_rotate(request, pk):
    integration = get_object_or_404(scoped(Integration, request), pk=pk)
    integration.token = _gen_token()
    integration.save(update_fields=["token"])
    messages.success(request, "Токен перевыпущен")
    return redirect("integrations:detail", pk=integration.pk)
