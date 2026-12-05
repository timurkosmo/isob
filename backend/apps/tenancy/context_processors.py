# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

def organization_context(request):
    return {
        "current_organization": getattr(request, "organization", None),
        "current_membership":   getattr(request, "membership", None),
        "available_organizations": getattr(request, "available_organizations", []),
    }
