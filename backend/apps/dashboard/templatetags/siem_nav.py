# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django import template
from django.urls import reverse, NoReverseMatch

register = template.Library()


@register.simple_tag
def nav_url(url_name):
    try:
        return reverse(url_name)
    except NoReverseMatch:
        return "#"


@register.simple_tag(takes_context=True)
def nav_active(context, url_name):
    request = context["request"]
    try:
        url = reverse(url_name)
    except NoReverseMatch:
        return False
    if url == "/":
        return request.path == url
    return request.path == url or request.path.startswith(url)


@register.simple_tag(takes_context=True)
def has_perm(context, perm):
    return _has(context["request"], perm)


def _has(request, perm: str) -> bool:
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return False
    if getattr(user, "is_platform_staff", False):
        return True
    m = getattr(request, "membership", None)
    return bool(m and m.has_perm(perm))
