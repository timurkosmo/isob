# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_POST
from datetime import timedelta

from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped, resolve_target_org
from siem_core.pagination import paginate
from .models import TableList, ListEntry


@login_required
def list_index(request):
    alive = Q(entries__expires_at__isnull=True) | Q(entries__expires_at__gte=timezone.now())
    qs = (scoped(TableList, request).select_related("organization")
          .annotate(entries_count=Count("entries", filter=alive)))
    f = {
        "q":            request.GET.get("q", ""),
        "kind":         request.GET.getlist("kind"),
        "organization": request.GET.getlist("organization"),
    }
    if f["q"]:    qs = qs.filter(name__icontains=f["q"])
    if f["kind"]: qs = qs.filter(kind__in=f["kind"])
    if f["organization"]:
        qs = qs.filter(organization_id__in=f["organization"])
    page_obj = paginate(request, qs.order_by("name"), per_page=50)
    lists = list(page_obj.object_list)
    return render(request, "lists/list.html", {
        "page_obj": page_obj,
        "lists":    lists,
        "filters":  f,
        "kinds":    TableList.Kind.choices,
    })


@login_required
def list_detail(request, pk):
    qs = scoped(TableList, request)
    lst = get_object_or_404(qs, pk=pk)
    # TTL: истёкшие записи удаляем при просмотре списка
    lst.entries.filter(expires_at__lt=timezone.now()).delete()
    entries = lst.entries.order_by("-created_at", "-id")[:500]
    return render(request, "lists/detail.html",
                  {"list": lst, "entries": entries,
                   "kinds": TableList.Kind.choices})


@login_required
@require_perm("manage_lists")
def list_create(request):
    if request.method == "POST":
        target_org = resolve_target_org(request)
        if not target_org:
            messages.error(request, "Выберите организацию")
            return redirect("lists:create")
        name = request.POST["name"]
        if TableList.objects.filter(organization=target_org, name=name).exists():
            messages.error(request, "Список с таким именем уже существует")
        else:
            lst = TableList.objects.create(
                organization=target_org,
                name=name,
                kind=request.POST.get("kind", TableList.Kind.STATIC),
                description=request.POST.get("description", ""),
                default_ttl_seconds=int(request.POST.get("default_ttl_seconds") or 0))
            messages.success(request, "Список создан")
            return redirect("lists:detail", pk=lst.pk)
    return render(request, "lists/form.html",
                  {"list": None, "kinds": TableList.Kind.choices})


@login_required
@require_perm("manage_lists")
def list_edit(request, pk):
    lst = get_object_or_404(scoped(TableList, request), pk=pk)
    if request.method == "POST":
        lst.name = request.POST["name"]
        lst.kind = request.POST.get("kind", lst.kind)
        lst.description = request.POST.get("description", "")
        lst.default_ttl_seconds = int(request.POST.get("default_ttl_seconds") or 0)
        lst.save()
        messages.success(request, "Сохранено")
        return redirect("lists:detail", pk=lst.pk)
    return render(request, "lists/form.html",
                  {"list": lst, "kinds": TableList.Kind.choices})


@login_required
@require_perm("manage_lists")
@require_POST
def list_delete(request, pk):
    lst = get_object_or_404(scoped(TableList, request), pk=pk)
    lst.delete()
    messages.success(request, "Список удалён")
    return redirect("lists:list")


@login_required
@require_perm("manage_lists")
@require_POST
def entry_add(request, pk):
    lst = get_object_or_404(scoped(TableList, request), pk=pk)
    raw = request.POST.get("values", "").strip()
    if not raw:
        messages.error(request, "Укажите значения")
        return redirect("lists:detail", pk=pk)
    values = [v.strip() for v in raw.replace("\r", "").split("\n") if v.strip()]
    ttl = int(request.POST.get("ttl_seconds") or lst.default_ttl_seconds or 0)
    expires_at = timezone.now() + timedelta(seconds=ttl) if ttl > 0 else None
    added = 0
    for v in values:
        _, created = ListEntry.objects.get_or_create(
            list=lst, value=v,
            defaults={"added_by": f"user:{request.user.id}",
                      "expires_at": expires_at})
        if created:
            added += 1
    messages.success(request, f"Добавлено записей: {added} (из {len(values)})")
    return redirect("lists:detail", pk=pk)


@login_required
@require_perm("manage_lists")
@require_POST
def entry_delete(request, entry_id):
    entry = get_object_or_404(
        ListEntry.objects.select_related("list"),
        pk=entry_id)
    # Проверим доступ через scoped
    if not scoped(TableList, request).filter(pk=entry.list_id).exists():
        messages.error(request, "Нет доступа")
        return redirect("lists:list")
    list_pk = entry.list_id
    entry.delete()
    messages.success(request, "Запись удалена")
    return redirect("lists:detail", pk=list_pk)
