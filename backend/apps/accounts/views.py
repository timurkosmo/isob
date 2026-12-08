# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import messages
from django.contrib.auth import update_session_auth_hash
from django.contrib.auth.decorators import login_required, user_passes_test
from django.http import HttpResponseBadRequest, HttpResponseForbidden
from django.shortcuts import redirect, render, get_object_or_404
from django.views.decorators.http import require_POST
from django.utils import timezone
from django.utils.text import slugify

from .models import Organization, Membership, Role, User, APIToken


def _platform_staff(u):
    return u.is_authenticated and u.is_platform_staff


# Разделы, у которых есть списки. При смене организации с детальной страницы
# объекта — редиректим на список раздела, чтобы не получить 404 на чужом объекте.
SECTION_LISTS = {
    "/incidents/":    "/incidents/",
    "/alerts/":       "/alerts/",
    "/assets/":       "/assets/",
    "/rules/":        "/rules/",
    "/sources/":      "/sources/",
    "/integrations/": "/integrations/",
    "/lists/":        "/lists/",
    "/reports/":      "/reports/",
    "/events/":       "/events/",
    "/ai/":           "/ai/",
    "/signatures/":   "/signatures/",
}


def _safe_redirect_target(request):
    """Возвращает безопасный URL после смены организации.
    Если пользователь был на детальной карточке — редиректим на список.
    Если на списке — остаёмся. Иначе на главную."""
    referer = request.META.get("HTTP_REFERER", "/")
    # Вытаскиваем path из referer
    from urllib.parse import urlparse
    try:
        path = urlparse(referer).path or "/"
    except Exception:
        return "/"
    # Если path начинается с одного из разделов и в нём больше трёх сегментов
    # (значит это не корень списка, а что-то внутри) — редиректим на корень раздела.
    for prefix, list_url in SECTION_LISTS.items():
        if path.startswith(prefix):
            # Остальное после префикса
            rest = path[len(prefix):].strip("/")
            if rest:
                return list_url
            return path
    # Админский раздел и прочее — на главную
    if path.startswith("/admin-panel/") or path.startswith("/accounts/"):
        return "/"
    return path


@login_required
@require_POST
def switch_organization(request):
    """Сохраняет выбор организаций в шапке. Пустой список - все организации."""
    target = _safe_redirect_target(request)
    accessible = {o.id for o in request.accessible_organizations}

    def ids(values):
        return {int(v) for v in values if str(v).isdigit()} & accessible

    if request.POST.get("org_id") == "all":
        sel = set()
    elif request.POST.get("only"):
        sel = ids([request.POST["only"]])
    else:
        sel = ids(request.POST.getlist("org_ids") or [request.POST.get("org_id", "")])
        if not sel:
            messages.error(request, "Выберите хотя бы одну организацию")
            return redirect(target)
    if sel == accessible:
        sel = set()        # все: новые организации попадут в выбор автоматически
    request.user.org_selection = sorted(sel)
    request.user.save(update_fields=["org_selection"])
    return redirect(target)

# -------- Профиль --------

@login_required
def profile(request):
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "update_profile":
            u = request.user
            u.first_name = request.POST.get("first_name", "").strip()
            u.last_name  = request.POST.get("last_name",  "").strip()
            u.email      = request.POST.get("email", "").strip()
            u.save(update_fields=["first_name", "last_name", "email"])
            messages.success(request, "Профиль обновлён")
        elif action == "change_password":
            old = request.POST.get("old_password", "")
            new = request.POST.get("new_password", "")
            new2 = request.POST.get("new_password_confirm", "")
            if not request.user.check_password(old):
                messages.error(request, "Текущий пароль указан неверно")
            elif new != new2:
                messages.error(request, "Новые пароли не совпадают")
            elif len(new) < 8:
                messages.error(request, "Минимальная длина пароля — 8 символов")
            else:
                request.user.set_password(new)
                request.user.save()
                update_session_auth_hash(request, request.user)
                messages.success(request, "Пароль изменён")
        return redirect("accounts:profile")
    return render(request, "accounts/profile.html")


# -------- API-токены --------

@login_required
def tokens(request):
    new_token_value = None
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "create":
            name   = request.POST.get("name", "").strip() or "без названия"
            org_id = request.POST.get("organization") or None
            scope  = ["read"]          # API только читает данные
            expires_days = int(request.POST.get("expires_days") or 0)
            expires_at = (timezone.now() + timezone.timedelta(days=expires_days)
                          if expires_days > 0 else None)

            # проверим, что у пользователя есть доступ к указанной орг
            if org_id:
                org_id = int(org_id)
                if not (request.user.is_platform_staff
                        or request.user.memberships.filter(organization_id=org_id).exists()):
                    return HttpResponseForbidden("Нет доступа к организации")

            t = APIToken.objects.create(
                user=request.user,
                organization_id=org_id,
                name=name,
                scope=scope,
                token=APIToken.generate(),
                expires_at=expires_at,
            )
            new_token_value = t.token
            messages.success(request, "Токен создан. Скопируйте его сейчас: "
                                      "больше он показан не будет.")
        elif action == "revoke":
            t = get_object_or_404(APIToken, pk=int(request.POST["token_id"]),
                                  user=request.user)
            t.revoked_at = timezone.now()
            t.save(update_fields=["revoked_at"])
            messages.success(request, "Токен отозван")

    tokens = APIToken.objects.filter(user=request.user).order_by("-created_at", "-id")
    # для выбора орг при создании
    if request.user.is_platform_staff:
        orgs = Organization.objects.filter(is_active=True).order_by("name")
    else:
        orgs = [m.organization for m in
                request.user.memberships.filter(organization__is_active=True)
                .select_related("organization").order_by("organization__name")]

    return render(request, "accounts/tokens.html", {
        "tokens": tokens,
        "orgs":   orgs,
        "new_token_value": new_token_value,
    })


# -------- Организации (платформенные админы) --------

@user_passes_test(_platform_staff)
def org_list(request):
    from django.db.models import Count, Q
    from siem_core.pagination import paginate
    qs = Organization.objects.annotate(members_count=Count("memberships"))
    f = {"q": request.GET.get("q", ""), "status": request.GET.getlist("status")}
    if f["q"]:
        qs = qs.filter(Q(name__icontains=f["q"]) | Q(slug__icontains=f["q"]))
    if f["status"]:
        if "active" in f["status"] and "disabled" not in f["status"]:
            qs = qs.filter(is_active=True)
        elif "disabled" in f["status"] and "active" not in f["status"]:
            qs = qs.filter(is_active=False)
    page_obj = paginate(request, qs.order_by("name"), per_page=50)
    return render(request, "accounts/org_list.html", {
        "page_obj": page_obj,
        "orgs":     page_obj.object_list,
        "filters":  f,
        "status_options": [("active","Активна"), ("disabled","Отключена")],
    })


@user_passes_test(_platform_staff)
def org_create(request):
    if request.method == "POST":
        name = request.POST.get("name", "").strip()
        slug = request.POST.get("slug", "").strip() or slugify(name)
        if not name or not slug:
            messages.error(request, "Укажите имя и slug")
        elif Organization.objects.filter(slug=slug).exists():
            messages.error(request, f"Организация со slug '{slug}' уже существует")
        else:
            org = Organization.objects.create(name=name, slug=slug)
            from apps.sources.builtin import ensure_builtin_sources
            ensure_builtin_sources(org)
            if request.user.org_selection:   # созданная организация видна сразу
                request.user.org_selection = request.user.org_selection + [org.id]
                request.user.save(update_fields=["org_selection"])
            Membership.objects.get_or_create(
                user=request.user, organization=org,
                defaults={"role": Role.OWNER})
            messages.success(request, f"Организация '{org.name}' создана")
            return redirect("accounts:org_detail", pk=org.pk)
    return render(request, "accounts/org_form.html")


@user_passes_test(_platform_staff)
def org_detail(request, pk):
    org = get_object_or_404(Organization, pk=pk)
    members = (Membership.objects.filter(organization=org)
               .select_related("user").order_by("user__username"))
    return render(request, "accounts/org_detail.html",
                  {"org": org, "members": members, "roles": Role.choices})


@user_passes_test(_platform_staff)
def org_members(request, pk):
    org = get_object_or_404(Organization, pk=pk)
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "add":
            username = request.POST.get("username", "").strip()
            role     = request.POST.get("role", Role.VIEWER)
            try:
                user = User.objects.get(username=username)
                Membership.objects.update_or_create(
                    user=user, organization=org,
                    defaults={"role": role})
                messages.success(request, f"{username} добавлен как {role}")
            except User.DoesNotExist:
                messages.error(request, f"Пользователь '{username}' не найден")
        elif action == "remove":
            mid = int(request.POST.get("membership_id"))
            Membership.objects.filter(id=mid, organization=org).delete()
            messages.success(request, "Участник удалён")
        elif action == "change_role":
            mid  = int(request.POST.get("membership_id"))
            role = request.POST.get("role")
            Membership.objects.filter(id=mid, organization=org).update(role=role)
            messages.success(request, "Роль изменена")
    return redirect("accounts:org_detail", pk=pk)



@user_passes_test(_platform_staff)
def user_activity(request, pk):
    """Журнал действий конкретного пользователя."""
    user = get_object_or_404(User, pk=pk)

    from apps.audit.models import AuditEntry
    from siem_core.pagination import paginate

    qs = AuditEntry.objects.filter(user_id=user.id).order_by("-created_at", "-id")
    page_obj = paginate(request, qs, per_page=50)

    # Статистика за 30 дней
    from datetime import timedelta
    from django.utils import timezone
    last30 = timezone.now() - timedelta(days=30)
    stats = {
        "total":   qs.count(),
        "last30":  qs.filter(created_at__gte=last30).count(),
        "logins":  qs.filter(action="login").count(),
        "fails":   qs.filter(action="login_failed").count(),
    }

    return render(request, "accounts/user_activity.html", {
        "target_user": user,
        "page_obj": page_obj,
        "entries": page_obj.object_list,
        "stats": stats,
    })
