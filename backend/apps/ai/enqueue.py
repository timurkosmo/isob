# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Постановка задач ИИ в очередь с ограничением нагрузки на модель.

Повторное такое же задание по тому же объекту не создаётся в течение
AI_DEDUP_MINUTES. На организацию не больше AI_JOBS_PER_HOUR заданий в час.
Задания с ошибкой повтор не блокируют.
"""
from datetime import timedelta

from django.conf import settings
from django.utils import timezone

from .models import AIProfile, AIJob
from .resolver import resolve_profile


def enqueue(*, organization, task_kind, object_type, object_id,
            payload=None, source_id=None):
    """Создаёт AIJob. Возвращает (job, сообщение_об_ошибке)."""
    label = dict(AIProfile.TaskKind.choices).get(task_kind, task_kind)
    profile = resolve_profile(organization, task_kind, source_id=source_id)
    if profile is None:
        return None, (f"Не настроен ИИ-профиль для задачи «{label}». "
                      "Откройте раздел «ИИ-аналитика → Привязки».")
    now = timezone.now()

    dedup = getattr(settings, "AI_DEDUP_MINUTES", 10)
    if dedup:
        recent = (AIJob.objects
                  .filter(organization=organization, type=task_kind,
                          object_type=object_type, object_id=object_id,
                          created_at__gte=now - timedelta(minutes=dedup))
                  .exclude(status=AIJob.Status.FAIL)
                  .order_by("-created_at", "-id").first())
        if recent:
            state = "в очереди" if recent.status in ("queued", "run") else "уже выполнено"
            return recent, (f"Задание «{label}» по этому объекту {state} "
                          f"(создано в {timezone.localtime(recent.created_at):%H:%M}). "
                          f"Повторный запуск - не раньше чем через {dedup} мин после него.")

    limit = getattr(settings, "AI_JOBS_PER_HOUR", 60)
    if limit:
        n = AIJob.objects.filter(organization=organization,
                                 created_at__gte=now - timedelta(hours=1)).count()
        if n >= limit:
            return None, (f"Достигнут лимит ИИ-заданий организации: {limit} в час. "
                          "Повторите позже.")

    job = AIJob.objects.create(
        organization=organization, type=task_kind,
        object_type=object_type, object_id=object_id,
        status=AIJob.Status.QUEUED, profile=profile, payload=payload or {})
    return job, ""
