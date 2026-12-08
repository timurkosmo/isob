# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from functools import wraps

from django.http import HttpResponseForbidden
from rest_framework.permissions import BasePermission


def user_has_perm(request, perm):
    """Право в текущем выборе организаций.

    Одна организация - роль в ней. Несколько - право должно быть
    в каждой выбранной: выборки ограничены этими организациями,
    поэтому действие над объектом любой из них допустимо.
    """
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return False
    if getattr(user, "is_platform_staff", False):
        return True
    m = getattr(request, "membership", None)
    if m is not None:
        return m.has_perm(perm)
    if getattr(request, "all_orgs", False):
        ms = getattr(request, "selected_memberships", [])
        return bool(ms) and all(x.has_perm(perm) for x in ms)
    return False


def require_perm(perm):
    def decorator(view_func):
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            if user_has_perm(request, perm):
                return view_func(request, *args, **kwargs)
            text = ("Недостаточно прав хотя бы в одной из выбранных организаций. "
                    "Выберите в шапке одну организацию."
                    if getattr(request, "all_orgs", False) else "Недостаточно прав")
            return HttpResponseForbidden(text, content_type="text/plain; charset=utf-8")
        return _wrapped
    return decorator


class HasOrgPerm(BasePermission):
    required_perm = ""

    def has_permission(self, request, view):
        perm = getattr(view, "required_perm", self.required_perm)
        if not (request.user and request.user.is_authenticated):
            return False
        return user_has_perm(request, perm) if perm else True
