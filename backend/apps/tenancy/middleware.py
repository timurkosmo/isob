# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from apps.accounts.models import Membership, Organization


class CurrentOrganizationMiddleware:
    """Определяет контекст организации для запроса.

    Поля на request:
      - organization: выбранная организация или None (режим «все»)
      - all_orgs: True, если пользователь выбрал режим агрегации
      - available_organizations: список организаций, к которым есть доступ
      - membership: Membership для выбранной организации или None
    """
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.organization = None
        request.membership = None
        request.all_orgs = False
        request.available_organizations = []

        if request.user.is_authenticated:
            if request.user.is_platform_staff:
                orgs = list(Organization.objects.filter(is_active=True)
                            .order_by("name"))
                memberships = {m.organization_id: m for m in
                               Membership.objects.filter(user=request.user)}
            else:
                memberships_qs = (Membership.objects
                                  .filter(user=request.user,
                                          organization__is_active=True)
                                  .select_related("organization"))
                memberships = {m.organization_id: m for m in memberships_qs}
                orgs = [m.organization for m in memberships_qs]

            request.available_organizations = orgs

            if request.session.get("all_orgs"):
                request.all_orgs = True
            else:
                org_id = request.session.get("org_id")
                selected = next((o for o in orgs if o.id == org_id), None)
                if selected is None and orgs:
                    selected = orgs[0]
                    request.session["org_id"] = selected.id
                    request.session["all_orgs"] = False
                if selected:
                    request.organization = selected
                    request.membership = memberships.get(selected.id)

        return self.get_response(request)
