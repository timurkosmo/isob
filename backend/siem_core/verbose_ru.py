# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Русские названия разделов, моделей и полей для административного интерфейса /admin/.

Вызывается из AccountsConfig.ready(), когда все модели уже загружены.
Подписи полей входят в описание миграций: после правки словаря выполните
makemigrations, структура базы при этом не меняется.
"""
from django.apps import apps
from django.contrib import admin
from django.db import models

APPS = {
    "accounts": "Пользователи и организации", "assets": "Активы", "sources": "Источники",
    "integrations": "Интеграции", "rules": "Правила обнаружения", "alerts": "Оповещения",
    "incidents": "Инциденты", "lists": "Табличные списки", "ai": "ИИ-аналитика",
    "reports": "Отчёты", "audit": "Аудит", "notifications": "Уведомления",
    "signatures": "Базы сигнатур",
}

MODELS = {
    "accounts.Organization": ("организация", "организации"),
    "accounts.Membership": ("участник организации", "участники организаций"),
    "accounts.APIToken": ("API-токен", "API-токены"),
    "assets.Asset": ("актив", "активы"),
    "assets.AssetGroup": ("группа активов", "группы активов"),
    "sources.Source": ("источник", "источники"),
    "integrations.Integration": ("интеграция", "интеграции"),
    "rules.Rule": ("правило обнаружения", "правила обнаружения"),
    "rules.RuleVersion": ("версия правила", "версии правил"),
    "alerts.Alert": ("оповещение", "оповещения"),
    "incidents.Incident": ("инцидент", "инциденты"),
    "incidents.TimelineEntry": ("запись таймлайна", "таймлайн"),
    "lists.TableList": ("табличный список", "табличные списки"),
    "lists.ListEntry": ("запись списка", "записи списков"),
    "ai.AIProvider": ("провайдер ИИ", "провайдеры ИИ"),
    "ai.AIProfile": ("профиль ИИ", "профили ИИ"),
    "ai.AIProfileBinding": ("привязка профиля", "привязки профилей"),
    "ai.AIJob": ("задание ИИ", "задания ИИ"),
    "reports.Report": ("отчёт", "отчёты"),
    "audit.AuditEntry": ("запись аудита", "журнал аудита"),
    "notifications.Channel": ("канал уведомлений", "каналы уведомлений"),
    "notifications.NotificationLog": ("отправка уведомления", "журнал отправок"),
    "signatures.SignatureFeed": ("база сигнатур", "базы сигнатур"),
    "signatures.SignatureImport": ("загрузка правил", "журнал загрузок"),
    "signatures.SignatureRule": ("правило библиотеки", "библиотека правил"),
}

FIELDS = {
    "organization": "организация", "organization_id": "ID организации",
    "created_at": "создано", "updated_at": "изменено",
    "name": "название", "slug": "идентификатор", "description": "описание",
    "enabled": "включено", "is_active": "активна", "status": "статус", "state": "состояние",
    "kind": "тип", "severity": "критичность", "priority": "приоритет", "version": "версия",
    "user": "пользователь", "user_id": "ID пользователя", "author": "автор",
    "role": "роль", "extra_permissions": "дополнительные права",
    "denied_permissions": "запрещённые права", "asset_scope": "доступные активы",
    "asset_group_ids": "доступные группы активов",
    "token": "токен", "scope": "области действия", "last_used_at": "последнее использование",
    "expires_at": "истекает", "revoked_at": "отозван",
    "asset": "актив", "assets": "активы", "source": "источник", "rule": "правило",
    "group": "группа", "parent": "родительская группа", "color": "цвет",
    "environment": "окружение", "criticality": "критичность (1-5)", "domains": "домены",
    "ip_addresses": "IP-адреса", "owner": "владелец", "team": "команда", "tags": "теги",
    "parser": "парсер", "sample_payload": "пример сообщения", "is_builtin": "встроенный",
    "transport": "транспорт", "last_event_at": "последнее событие", "eps": "EPS",
    "parse_error_rate": "доля ошибок разбора", "disabled_by_asset": "выключена вместе с активом",
    "attack_techniques": "техники ATT&CK", "owasp": "категории OWASP",
    "sigma_yaml": "текст правила (Sigma YAML)", "exec_status": "статус исполнения",
    "exec_error": "причина неисполнения", "exec_checked_at": "проверено коррелятором",
    "subject_ip": "IP субъекта", "subject_user": "логин субъекта",
    "evidence_count": "событий в основании", "source_kind": "происхождение", "note": "комментарий",
    "number": "номер", "title": "название", "category": "категория", "assignee": "ответственный",
    "closed_at": "закрыт", "close_reason": "итог закрытия", "close_comment": "комментарий к закрытию",
    "ai_summary": "сводка ИИ", "incident": "инцидент", "occurred_at": "время", "payload": "данные",
    "list": "список", "value": "значение", "added_by": "добавил",
    "default_ttl_seconds": "срок жизни по умолчанию, с",
    "base_url": "базовый URL", "api_key_encrypted": "API-ключ (зашифрован)",
    "default_model": "модель по умолчанию", "extra_headers": "дополнительные заголовки",
    "timeout_s": "таймаут, с", "provider": "провайдер", "model_name": "модель",
    "task_kind": "задача", "system_prompt": "инструкция (system prompt)",
    "temperature": "temperature", "max_tokens": "max tokens", "profile": "профиль",
    "type": "тип задания", "object_type": "тип объекта", "object_id": "ID объекта",
    "result": "результат", "worker_id": "воркер", "started_at": "начато",
    "finished_at": "завершено", "duration_ms": "длительность, мс",
    "tokens_prompt": "токены запроса", "tokens_completion": "токены ответа", "error": "ошибка",
    "template": "шаблон", "params": "параметры", "period_from": "период с",
    "period_to": "период по", "file": "файл",
    "action": "действие",
    "email_recipients": "получатели", "email_subject_prefix": "префикс темы письма",
    "webhook_url": "URL webhook", "webhook_method": "метод", "webhook_headers": "заголовки webhook",
    "webhook_secret": "секрет HMAC", "severity_filter": "фильтр критичности",
    "channel": "канал", "channel_name": "имя канала", "channel_kind": "тип канала",
    "event_kind": "вид события", "subject": "тема", "recipients": "получатели",
    "http_status": "HTTP-код", "payload_preview": "тело запроса", "response_preview": "ответ",
    "url": "адрес репозитория", "feed": "база сигнатур", "rules_added": "добавлено",
    "rules_updated": "обновлено", "rules_skipped": "пропущено", "rules_total": "всего в базе",
    "log": "журнал выполнения",
    "library_rule": "правило библиотеки", "last_import": "последний импорт",
    "last_change": "изменение в последнем импорте",
}

OVERRIDES = {
    "accounts.User.is_platform_staff": "сотрудник платформы",
    "accounts.User.org_selection": "выбранные организации",
    "accounts.APIToken.name": "назначение",
    "assets.Asset.name": "имя", "sources.Source.name": "имя",
    "integrations.Integration.name": "имя", "ai.AIProvider.name": "имя",
    "ai.AIProfile.name": "имя", "notifications.Channel.name": "имя",
    "incidents.TimelineEntry.kind": "вид записи", "notifications.Channel.kind": "тип канала",
    "ai.AIProfileBinding.source": "источник данных",
    "ai.AIProfileBinding.priority": "приоритет выбора",
    "accounts.Organization.created_at": "создана",
}


def apply():
    for label, title in APPS.items():
        try:
            apps.get_app_config(label).verbose_name = title
        except LookupError:
            pass
    for model in apps.get_models():
        opts = model._meta
        if opts.app_label not in APPS:
            continue
        key = f"{opts.app_label}.{opts.object_name}"
        if key in MODELS:
            opts.verbose_name, opts.verbose_name_plural = MODELS[key]
        for f in opts.get_fields():
            if not isinstance(f, models.Field) or f.auto_created or f.name == "id":
                continue
            # у пользователя стандартные поля Django уже переведены
            title = OVERRIDES.get(f"{key}.{f.name}") or (None if key == "accounts.User" else FIELDS.get(f.name))
            if title:
                f.verbose_name = title

    admin.site.site_header = "ИСОБ - администрирование"
    admin.site.site_title = "ИСОБ"
    admin.site.index_title = "Управление данными"
    admin.site.site_url = "/"
