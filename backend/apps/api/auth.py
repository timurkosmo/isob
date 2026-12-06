# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Аутентификация REST API по персональному токену со страницы «API-токены»."""
from datetime import timedelta

from django.utils import timezone
from drf_spectacular.extensions import OpenApiAuthenticationExtension
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed


class APITokenAuthentication(BaseAuthentication):
    """Заголовок Authorization: Bearer <токен>. Возвращает (пользователь, токен)."""

    def authenticate(self, request):
        header = request.META.get("HTTP_AUTHORIZATION", "")
        if not header.startswith("Bearer "):
            return None
        from apps.accounts.models import APIToken
        raw = header[7:].strip()
        tok = (APIToken.objects.select_related("user", "organization")
               .filter(token=raw).first()) if raw else None
        if tok is None or not tok.is_active or not tok.user.is_active:
            raise AuthenticationFailed("Недействительный, отозванный или просроченный токен")
        now = timezone.now()
        # время последнего использования обновляем не чаще раза в минуту
        if not tok.last_used_at or now - tok.last_used_at > timedelta(minutes=1):
            APIToken.objects.filter(pk=tok.pk).update(last_used_at=now)
        return tok.user, tok

    def authenticate_header(self, request):
        # без этого DRF ответил бы 403 вместо 401
        return 'Bearer realm="isob"'


class APITokenScheme(OpenApiAuthenticationExtension):
    """Описание схемы авторизации для /api/docs/."""
    target_class = "apps.api.auth.APITokenAuthentication"
    name = "ApiToken"

    def get_security_definition(self, auto_schema):
        return {"type": "http", "scheme": "bearer"}
