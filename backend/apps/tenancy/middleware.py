# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from apps.accounts.models import Membership, Organization


class CurrentOrganizationMiddleware:
    """Определяет организации запроса по сохранённому выбору пользователя.

    Выбор хранится в User.org_selection и не сбрасывается при перелогине.
    Пустой список - «Все организации», включая доступные позже.

    Поля на request:
      accessible_organizations - все организации, доступные пользователю;
      available_organizations  - выбранные (по ним ограничиваются выборки);
      org_selection_all        - выбраны все доступные;
      organization, membership - если выбрана одна организация;
      all_orgs                 - выбрано больше одной;
      selected_memberships     - членства в выбранных организациях.
    """
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        request.organization = None
        request.membership = None
        request.all_orgs = False
        request.org_selection_all = False
        request.accessible_organizations = []
        request.available_organizations = []
        request.selected_memberships = []

        user = request.user
        if user.is_authenticated:
            memberships = {m.organization_id: m for m in
                           Membership.objects.filter(user=user, organization__is_active=True)
                           .select_related("organization")}
            if user.is_platform_staff:
                orgs = list(Organization.objects.filter(is_active=True).order_by("name"))
            else:
                orgs = sorted((m.organization for m in memberships.values()),
                              key=lambda o: o.name.lower())

            wanted = {int(i) for i in (user.org_selection or []) if str(i).isdigit()}
            selected = [o for o in orgs if o.id in wanted] or orgs

            request.accessible_organizations = orgs
            request.available_organizations = selected
            request.org_selection_all = len(selected) == len(orgs)
            if len(selected) == 1:
                request.organization = selected[0]
                request.membership = memberships.get(selected[0].id)
            elif selected:
                request.all_orgs = True
                request.selected_memberships = [memberships[o.id] for o in selected
                                                if o.id in memberships]

        return self.get_response(request)
