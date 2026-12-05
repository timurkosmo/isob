# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Построение промптов для каждого типа задачи."""
from django.utils import timezone


DEFAULT_SYSTEM_SUMMARIZE = (
    "Ты аналитик центра мониторинга информационной безопасности (SOC). "
    "Готовишь краткую техническую сводку инцидента для руководителя смены. "
    "Пиши строго по-русски, деловым языком, без эмодзи. "
    "Структура ответа:\n"
    "1. Суть инцидента (1-2 предложения)\n"
    "2. Ключевые признаки (bullet-список)\n"
    "3. Затронутые активы\n"
    "4. Рекомендации по реагированию (bullet-список)\n"
    "5. Оценка уровня угрозы: низкий / средний / высокий / критический"
)


def build_summarize_incident(incident, alerts) -> list[dict]:
    """Готовит список messages для summarize_incident."""
    lines = []
    lines.append(f"Номер инцидента: {incident.number}")
    lines.append(f"Название: {incident.title}")
    lines.append(f"Приоритет: {incident.get_priority_display()}")
    lines.append(f"Статус: {incident.get_status_display()}")
    if incident.category:
        lines.append(f"Категория: {incident.category}")
    if incident.description:
        lines.append(f"\nОписание:\n{incident.description}")

    asset_names = list(incident.assets.values_list("name", flat=True))
    if asset_names:
        lines.append(f"\nЗатронутые активы: {', '.join(asset_names)}")

    if alerts:
        lines.append(f"\nСвязанные оповещения ({len(alerts)}):")
        for a in alerts[:15]:
            rule_name = a.rule.name if a.rule else "—"
            subj = str(a.subject_ip or a.subject_user or "—")
            lines.append(
                f"- [{a.get_severity_display()}] {rule_name} · "
                f"субъект {subj} · {a.created_at:%d.%m.%Y %H:%M}"
            )
        if len(alerts) > 15:
            lines.append(f"... и ещё {len(alerts) - 15} оповещений")

    lines.append(
        f"\nТекущее время: {timezone.now():%d.%m.%Y %H:%M} "
        f"(часовой пояс сервера).")

    user_content = "\n".join(lines)
    return [
        {"role": "system", "content": DEFAULT_SYSTEM_SUMMARIZE},
        {"role": "user", "content": user_content},
    ]
