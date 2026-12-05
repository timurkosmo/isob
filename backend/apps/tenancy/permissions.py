# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from functools import wraps
from django.http import HttpResponseForbidden
from rest_framework.permissions import BasePermission


def require_perm(perm):
    def decorator(view_func):
        @wraps(view_func)
        def _wrapped(request, *args, **kwargs):
            if getattr(request.user, "is_platform_staff", False):
                return view_func(request, *args, **kwargs)
            m = getattr(request, "membership", None)
            if not m or not m.has_perm(perm):
                return HttpResponseForbidden("Недостаточно прав")
            return view_func(request, *args, **kwargs)
        return _wrapped
    return decorator


class HasOrgPerm(BasePermission):
    required_perm = ""

    def has_permission(self, request, view):
        perm = getattr(view, "required_perm", self.required_perm)
        if request.user.is_authenticated and request.user.is_platform_staff:
            return True
        m = getattr(request, "membership", None)
        if not m:
            return False
        return m.has_perm(perm) if perm else True
