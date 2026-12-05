# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Выбор AIProfile для задачи и объекта."""
from .models import AIProfile, AIProfileBinding


def resolve_profile(organization, task_kind: str,
                    source_id: int | None = None) -> AIProfile | None:
    """Ищет профиль по приоритету специфичности.

    1) scope=source, source=X и profile.task_kind совпадает или generic
    2) scope=platform_task + task_kind=task_kind
    3) scope=organization_default
    В пределах уровня — по priority убыванию.
    """
    qs = AIProfileBinding.objects.filter(
        organization=organization, enabled=True,
        profile__enabled=True,
        profile__provider__enabled=True,
    ).select_related("profile", "profile__provider")

    # 1. По источнику
    if source_id:
        b = qs.filter(scope=AIProfileBinding.Scope.SOURCE,
                      source_id=source_id).order_by("-priority").first()
        if b:
            return b.profile

    # 2. По задаче
    b = qs.filter(scope=AIProfileBinding.Scope.PLATFORM_TASK,
                  task_kind=task_kind).order_by("-priority").first()
    if b:
        return b.profile

    # 3. Дефолт организации
    b = qs.filter(
        scope=AIProfileBinding.Scope.ORGANIZATION_DEFAULT
    ).order_by("-priority").first()
    if b:
        return b.profile

    return None
