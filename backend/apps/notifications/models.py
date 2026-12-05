# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.db import models
from apps.tenancy.models import TenantModel


class Channel(TenantModel):
    class Kind(models.TextChoices):
        EMAIL   = "email",   "Email"
        WEBHOOK = "webhook", "Webhook (для мессенджеров и интеграций)"

    name = models.CharField(max_length=200)
    kind = models.CharField(max_length=30, choices=Kind.choices)

    # Унифицированный блок настроек, конкретные поля — ниже.
    # Также оставляем совместимость со старыми записями через `config`.
    config = models.JSONField(default=dict, blank=True)

    # Email
    email_recipients = models.TextField(
        blank=True,
        help_text="Получатели, по одному адресу в строке или через запятую.")
    email_subject_prefix = models.CharField(
        max_length=50, blank=True, default="[ИСОБ]",
        help_text="Префикс темы письма.")

    # Webhook (подходит для МАКС, VK Teams, собственных интеграций)
    webhook_url = models.URLField(blank=True)
    webhook_method = models.CharField(
        max_length=10, default="POST",
        choices=[("POST", "POST"), ("PUT", "PUT")])
    webhook_headers = models.JSONField(
        default=dict, blank=True,
        help_text='JSON со словарём заголовков. Пример: {"Authorization": "Bearer ..."}')
    webhook_secret = models.CharField(
        max_length=200, blank=True,
        help_text="Секрет, которым будет подписано тело запроса (HMAC-SHA256 в заголовке X-ISOB-Signature).")

    # Уровни, на которые реагирует канал (пусто → все)
    severity_filter = models.JSONField(
        default=list, blank=True,
        help_text="Список критичностей: critical, high, medium, low. Пусто — все.")

    enabled = models.BooleanField(default=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} ({self.get_kind_display()})"


    import json as _json  # type: ignore

    @property
    def webhook_headers_json(self):
        """Красивый JSON-дамп для textarea. Пусто → пусто."""
        import json
        if not self.webhook_headers:
            return ""
        try:
            return json.dumps(self.webhook_headers, ensure_ascii=False, indent=2)
        except (TypeError, ValueError):
            return str(self.webhook_headers)


class NotificationLog(TenantModel):
    class Status(models.TextChoices):
        OK    = "ok",    "Доставлено"
        FAIL  = "fail",  "Ошибка"
        RETRY = "retry", "Повтор"

    channel = models.ForeignKey(Channel, on_delete=models.SET_NULL,
                                null=True, blank=True,
                                related_name="logs")
    channel_name = models.CharField(max_length=200, blank=True,
                                     help_text="Снимок имени канала на момент отправки")
    channel_kind = models.CharField(max_length=30, blank=True)

    # Что именно отправили
    event_kind = models.CharField(
        max_length=30, blank=True,
        help_text="alert | incident | system | test")
    object_type = models.CharField(max_length=30, blank=True)
    object_id = models.CharField(max_length=50, blank=True)
    severity = models.CharField(max_length=20, blank=True)
    subject = models.CharField(max_length=500, blank=True)
    recipients = models.CharField(max_length=1000, blank=True,
                                   help_text="Email-адреса или URL webhook")

    # Результат
    status = models.CharField(max_length=10, choices=Status.choices)
    http_status = models.PositiveIntegerField(null=True, blank=True)
    duration_ms = models.PositiveIntegerField(default=0)
    error = models.TextField(blank=True)
    # Полные тело запроса/ответа храним для отладки (ограниченно)
    payload_preview = models.TextField(blank=True)
    response_preview = models.TextField(blank=True)

    class Meta:
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["organization", "-created_at"]),
            models.Index(fields=["channel", "-created_at"]),
        ]

    def __str__(self):
        return f"{self.get_status_display()} / {self.channel_name} / {self.created_at:%d.%m %H:%M}"
