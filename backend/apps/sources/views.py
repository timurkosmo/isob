# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect, get_object_or_404
from django.views.decorators.http import require_POST

from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped, resolve_target_org
from siem_core.pagination import paginate
from .models import Source


@login_required
def source_list(request):
    qs = scoped(Source, request).prefetch_related("integrations__asset")
    f = {
        "q":            request.GET.get("q", ""),
        "organization": request.GET.getlist("organization"),
    }
    if f["q"]:
        qs = qs.filter(name__icontains=f["q"])
    if f["organization"]:
        qs = qs.filter(organization_id__in=f["organization"])
    page_obj = paginate(request, qs.order_by("name"), per_page=50)

    sources = []
    for s in page_obj.object_list:
        s.integrations_count = s.integrations.count()
        s.integrations_preview = list(s.integrations.all()[:3])
        sources.append(s)

    return render(request, "sources/list.html", {
        "page_obj": page_obj,
        "sources":  sources,
        "filters":  f,
    })


@login_required
def source_detail(request, pk):
    s = get_object_or_404(scoped(Source, request), pk=pk)
    integrations = s.integrations.select_related("asset").order_by("name")

    # Привязка ИИ-профиля к этому источнику (если есть)
    from apps.ai.models import AIProfileBinding
    ai_binding = (AIProfileBinding.objects
                  .filter(organization=s.organization,
                          scope=AIProfileBinding.Scope.SOURCE,
                          source=s)
                  .select_related("profile", "profile__provider")
                  .first())

    return render(request, "sources/detail.html", {
        "source":       s,
        "integrations": integrations,
        "ai_binding":   ai_binding,
    })


@login_required
@require_perm("manage_sources")
def source_create(request):
    if request.method == "POST":
        target_org = resolve_target_org(request)
        if not target_org:
            messages.error(request, "Выберите организацию")
            return redirect("sources:create")
        s = Source.objects.create(
            organization=target_org,
            name=request.POST["name"],
            kind=request.POST.get("kind", "custom"),
            description=request.POST.get("description", ""),
            parser=request.POST.get("parser", "none"),
            enabled=request.POST.get("enabled") == "on",
        )
        messages.success(request, "Источник создан")
        return redirect("sources:detail", pk=s.pk)
    return render(request, "sources/form.html", {"source": None})


@login_required
@require_perm("manage_sources")
def source_edit(request, pk):
    s = get_object_or_404(scoped(Source, request), pk=pk)
    if request.method == "POST":
        if s.is_builtin:
            s.description = request.POST.get("description", s.description)
            s.enabled = request.POST.get("enabled") == "on"
        else:
            s.name = request.POST["name"]
            s.description = request.POST.get("description", "")
            s.parser = request.POST.get("parser", "none")
            s.enabled = request.POST.get("enabled") == "on"
        s.save()
        messages.success(request, "Сохранено")
        return redirect("sources:detail", pk=s.pk)
    return render(request, "sources/form.html", {"source": s})


@login_required
@require_perm("manage_sources")
@require_POST
def source_delete(request, pk):
    s = get_object_or_404(scoped(Source, request), pk=pk)
    if s.is_builtin:
        messages.error(request, "Встроенный источник удалить нельзя")
    elif s.integrations.exists():
        messages.error(request,
            f"У источника есть {s.integrations.count()} интеграций. Сначала удалите их.")
    else:
        s.delete()
        messages.success(request, "Источник удалён")
    return redirect("sources:list")
