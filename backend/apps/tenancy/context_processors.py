# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

def organization_context(request):
    accessible = getattr(request, "accessible_organizations", [])
    selected = getattr(request, "available_organizations", [])
    return {
        "current_organization":     getattr(request, "organization", None),
        "current_membership":       getattr(request, "membership", None),
        "available_organizations":  selected,
        "accessible_organizations": accessible,
        "accessible_org_ids":       [str(o.id) for o in accessible],
        "selected_org_ids":         [str(o.id) for o in selected],
        "org_selection_all":        getattr(request, "org_selection_all", False),
    }
