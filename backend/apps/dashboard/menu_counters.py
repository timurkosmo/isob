# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Счётчики бокового меню и колокольчик в шапке.

Считаются на каждой странице, поэтому кэшируются в Valkey на 30 секунд.
Если Valkey недоступен, считаем напрямую, а не роняем страницу.
"""
import logging
from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

log = logging.getLogger("siem")

ATTENTION_DAYS = 7          # окно для «требуют внимания»
CACHE_TTL = 30
EMPTY = {"alerts_high": 0, "incidents_open": 0,
         "integrations_problem": 0, "ai_fail": 0}


def _org_ids(request):
    if not request.user.is_authenticated:
        return []
    if request.all_orgs:
        return sorted(o.id for o in request.available_organizations)
    if request.organization:
        return [request.organization.id]
    return []


def attention_alerts(org_ids):
    """Необработанные критичные и высокие оповещения за ATTENTION_DAYS."""
    from apps.alerts.models import Alert
    since = timezone.now() - timedelta(days=ATTENTION_DAYS)
    return Alert.objects.filter(
        organization_id__in=org_ids,
        severity__in=["critical", "high"],
        status__in=["new", "in_progress"],
        created_at__gte=since)


def _compute(org_ids):
    from apps.incidents.models import Incident
    from apps.integrations.models import Integration
    from apps.ai.models import AIJob
    return {
        "alerts_high": attention_alerts(org_ids).count(),
        "incidents_open": Incident.objects.filter(organization_id__in=org_ids)
                                  .exclude(status__in=["closed", "false"]).count(),
        "integrations_problem": Integration.objects.filter(organization_id__in=org_ids)
                                           .exclude(state="ok").exclude(asset__status="disabled").count(),
        "ai_fail": AIJob.objects.filter(
            organization_id__in=org_ids, status="fail",
            created_at__gte=timezone.now() - timedelta(hours=24)).count(),
    }


def get_counters(org_ids):
    if not org_ids:
        return dict(EMPTY)
    key = "menu:v1:" + ",".join(map(str, org_ids))
    try:
        val = cache.get(key)
    except Exception:
        val = None
    if val is not None:
        return val
    try:
        val = _compute(org_ids)
    except Exception:
        log.exception("menu counters failed")
        return dict(EMPTY)
    try:
        cache.set(key, val, CACHE_TTL)
    except Exception:
        pass
    return val


def menu_counters(request):
    return {"menu_counters": get_counters(_org_ids(request))}


def topbar_alerts(request):
    org_ids = _org_ids(request)
    if not org_ids:
        return {"topbar_alerts": [], "topbar_alerts_total": 0}
    try:
        items = list(attention_alerts(org_ids).select_related("rule")
                     .order_by("-created_at", "-id")[:5])
    except Exception:
        items = []
    return {"topbar_alerts": items,
            "topbar_alerts_total": get_counters(org_ids)["alerts_high"]}
