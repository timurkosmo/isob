# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Счётчики для бокового меню.

Считаем «горячие» метрики: открытые инциденты без ответственного, оповещения
за 24 часа высокой/критичной важности, проблемные источники, ошибки ИИ.
"""
from datetime import timedelta
from django.utils import timezone


def menu_counters(request):
    """Возвращает словарь счётчиков для sidebar."""
    if not request.user.is_authenticated:
        return {"menu_counters": {}}

    # Определяем набор org_id, по которым считать
    if request.all_orgs:
        org_ids = [o.id for o in request.available_organizations]
    elif request.organization:
        org_ids = [request.organization.id]
    else:
        return {"menu_counters": {}}

    if not org_ids:
        return {"menu_counters": {}}

    counters = {}

    try:
        from apps.alerts.models import Alert
        last24 = timezone.now() - timedelta(hours=24)
        counters["alerts_high"] = Alert.objects.filter(
            organization_id__in=org_ids,
            severity__in=["critical", "high"],
            status__in=["new", "in_progress"],
            created_at__gte=last24,
        ).count()
    except Exception:
        counters["alerts_high"] = 0

    try:
        from apps.incidents.models import Incident
        counters["incidents_open"] = Incident.objects.filter(
            organization_id__in=org_ids,
        ).exclude(status__in=["closed", "false"]).count()
    except Exception:
        counters["incidents_open"] = 0

    try:
        from apps.integrations.models import Integration
        counters["integrations_problem"] = Integration.objects.filter(
            organization_id__in=org_ids,
        ).exclude(state="ok").count()
    except Exception:
        counters["integrations_problem"] = 0

    try:
        from apps.ai.models import AIJob
        last24 = timezone.now() - timedelta(hours=24)
        counters["ai_fail"] = AIJob.objects.filter(
            organization_id__in=org_ids,
            status="fail",
            created_at__gte=last24,
        ).count()
    except Exception:
        counters["ai_fail"] = 0

    return {"menu_counters": counters}



def topbar_alerts(request):
    """Контекст-процессор. Последние критичные и высокие оповещения за 24ч."""
    if not request.user.is_authenticated:
        return {"topbar_alerts": []}

    try:
        from apps.alerts.models import Alert
        if request.all_orgs:
            org_ids = [o.id for o in request.available_organizations]
        elif request.organization:
            org_ids = [request.organization.id]
        else:
            return {"topbar_alerts": []}
        if not org_ids:
            return {"topbar_alerts": []}

        last24 = timezone.now() - timedelta(hours=24)
        qs = (Alert.objects.filter(
                    organization_id__in=org_ids,
                    severity__in=["critical", "high"],
                    status__in=["new", "in_progress"],
                    created_at__gte=last24)
                 .select_related("rule")
                 .order_by("-created_at")[:5])
        return {"topbar_alerts": list(qs)}
    except Exception:
        return {"topbar_alerts": []}
