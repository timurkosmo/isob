# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""REST API только для чтения: оповещения и инциденты.

Видимость: организации пользователя; если токен привязан к организации -
только она. Объект чужой организации отдаёт 404.
"""
import re

from django.utils import timezone
from django.utils.dateparse import parse_datetime
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema, extend_schema_view
from rest_framework import generics
from rest_framework.exceptions import ValidationError
from rest_framework.pagination import LimitOffsetPagination
from rest_framework.permissions import BasePermission
from rest_framework.throttling import UserRateThrottle

from apps.accounts.models import APIToken, Organization
from apps.alerts.models import Alert
from apps.incidents.models import Incident

from .serializers import AlertSerializer, IncidentSerializer


class ReadScope(BasePermission):
    message = "Токену нужна область read"

    def has_permission(self, request, view):
        if not (request.user and request.user.is_authenticated):
            return False
        tok = request.auth
        return not isinstance(tok, APIToken) or "read" in (tok.scope or [])


class Page(LimitOffsetPagination):
    max_limit = 500


def _csv(request, name):
    return [v.strip() for v in request.query_params.get(name, "").split(",") if v.strip()]


def _dt(request, name):
    raw = (request.query_params.get(name) or "").strip()
    if not raw:
        return None
    # «+» часового пояса в неэкранированном URL превращается в пробел
    raw = re.sub(r"(T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?) (\d{2}:?\d{2})$", r"\1+\2", raw)
    dt = parse_datetime(raw)
    if dt is None:
        raise ValidationError({name: "ожидается ISO 8601, например 2026-12-01T10:00:00Z"})
    return timezone.make_aware(dt) if timezone.is_naive(dt) else dt


def _org_ids(request):
    user = request.user
    if user.is_platform_staff:
        ids = set(Organization.objects.filter(is_active=True).values_list("id", flat=True))
    else:
        ids = set(user.memberships.filter(organization__is_active=True)
                  .values_list("organization_id", flat=True))
    if isinstance(request.auth, APIToken) and request.auth.organization_id:
        ids &= {request.auth.organization_id}
    wanted = _csv(request, "organization")
    if wanted:
        ids &= {int(x) for x in wanted if x.isdigit()}
    return ids


class _ReadOnly:
    permission_classes = [ReadScope]
    throttle_classes = [UserRateThrottle]
    pagination_class = Page


def _alerts(request):
    return (Alert.objects.filter(organization_id__in=_org_ids(request))
            .select_related("organization", "rule", "asset"))


def _incidents(request):
    return (Incident.objects.filter(organization_id__in=_org_ids(request))
            .select_related("organization", "assignee")
            .prefetch_related("assets", "timeline"))


# ---------- описание параметров для Swagger ----------

P_ORG = OpenApiParameter(
    "organization", str, description="ID организаций через запятую. Без параметра - все доступные токену")
P_SINCE = OpenApiParameter(
    "since", OpenApiTypes.DATETIME, description="Созданы не раньше, ISO 8601: `2026-12-01T00:00:00Z`")
P_SEVERITY = OpenApiParameter(
    "severity", str, description="Критичность через запятую: `critical`, `high`, `medium`, `low`")
P_ALERT_STATUS = OpenApiParameter(
    "status", str, description="Статус через запятую: `new`, `in_progress`, `confirmed`, `false`, `in_incident`")
P_INC_STATUS = OpenApiParameter(
    "status", str, description="Статус через запятую: `analysis`, `contain`, `eradicate`, `recover`, `closed`, `false`")
P_PRIORITY = OpenApiParameter(
    "priority", str, description="Приоритет через запятую: `p1`, `p2`, `p3`, `p4`")
P_UPDATED = OpenApiParameter(
    "updated_since", OpenApiTypes.DATETIME,
    description="Изменены не раньше, ISO 8601. Удобно для периодической синхронизации")


@extend_schema_view(get=extend_schema(
    tags=["Оповещения"], summary="Список оповещений",
    description="Оповещения новые первыми. Для опроса новых: `status=new&since=<время прошлого опроса>`.",
    parameters=[P_SEVERITY, P_ALERT_STATUS, P_SINCE, P_ORG]))
class AlertList(_ReadOnly, generics.ListAPIView):
    serializer_class = AlertSerializer

    def get_queryset(self):
        qs = _alerts(self.request).order_by("-created_at", "-id")
        if since := _dt(self.request, "since"):
            qs = qs.filter(created_at__gte=since)
        if v := _csv(self.request, "severity"):
            qs = qs.filter(severity__in=v)
        if v := _csv(self.request, "status"):
            qs = qs.filter(status__in=v)
        return qs


@extend_schema_view(get=extend_schema(
    tags=["Оповещения"], summary="Оповещение по ID",
    description="Оповещение другой организации возвращает 404."))
class AlertDetail(_ReadOnly, generics.RetrieveAPIView):
    serializer_class = AlertSerializer

    def get_queryset(self):
        return _alerts(self.request)


@extend_schema_view(get=extend_schema(
    tags=["Инциденты"], summary="Список инцидентов",
    description="Инциденты новые первыми. `alert_ids` - ID привязанных оповещений.",
    parameters=[P_INC_STATUS, P_PRIORITY, P_SINCE, P_UPDATED, P_ORG]))
class IncidentList(_ReadOnly, generics.ListAPIView):
    serializer_class = IncidentSerializer

    def get_queryset(self):
        qs = _incidents(self.request).order_by("-created_at", "-id")
        if since := _dt(self.request, "since"):
            qs = qs.filter(created_at__gte=since)
        if upd := _dt(self.request, "updated_since"):
            qs = qs.filter(updated_at__gte=upd)
        if v := _csv(self.request, "status"):
            qs = qs.filter(status__in=v)
        if v := _csv(self.request, "priority"):
            qs = qs.filter(priority__in=v)
        return qs


@extend_schema_view(get=extend_schema(
    tags=["Инциденты"], summary="Инцидент по ID",
    description="Инцидент другой организации возвращает 404."))
class IncidentDetail(_ReadOnly, generics.RetrieveAPIView):
    serializer_class = IncidentSerializer

    def get_queryset(self):
        return _incidents(self.request)
