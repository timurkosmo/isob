# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Постановка задач ИИ в очередь. Используется из views и management-команд."""
from .models import AIProfile, AIJob
from .resolver import resolve_profile


def enqueue(*, organization, task_kind, object_type, object_id,
            payload=None, source_id=None):
    """Создаёт AIJob с привязкой к подходящему профилю.
    Возвращает (job, error_message).
    """
    profile = resolve_profile(organization, task_kind, source_id=source_id)
    if profile is None:
        return None, (f"Не настроен ИИ-профиль для задачи "
                      f"«{dict(AIProfile.TaskKind.choices).get(task_kind, task_kind)}». "
                      "Откройте раздел «ИИ-аналитика → Привязки».")
    job = AIJob.objects.create(
        organization=organization,
        type=task_kind,
        object_type=object_type,
        object_id=object_id,
        status=AIJob.Status.QUEUED,
        profile=profile,
        payload=payload or {},
    )
    return job, ""
