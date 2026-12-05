# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Scoping querysets под режим «одна организация» или «все доступные»."""


def scoped(model, request):
    """Применяет фильтр organization в зависимости от режима запроса.

    Возвращает QuerySet. Если all_orgs, фильтрует по списку available_organizations.
    """
    qs = model.objects.all()  # bypass tenant manager
    if getattr(request, "all_orgs", False):
        org_ids = [o.id for o in request.available_organizations]
        return qs.filter(organization_id__in=org_ids)
    if request.organization:
        return qs.filter(organization=request.organization)
    return qs.none()


def resolve_target_org(request, raw_value=None):
    """Возвращает организацию, в которую создавать новый ресурс.
    
    В обычном режиме — request.organization.
    В режиме «Все организации» — берём из POST['organization'] (или raw_value).
    """
    if not getattr(request, "all_orgs", False):
        return request.organization

    from apps.accounts.models import Organization
    oid = raw_value or request.POST.get("organization") or ""
    if not oid:
        return None
    try:
        oid = int(oid)
    except (ValueError, TypeError):
        return None
    # проверим, что org доступна пользователю
    allowed = {o.id for o in request.available_organizations}
    if oid not in allowed:
        return None
    return Organization.objects.filter(id=oid).first()
