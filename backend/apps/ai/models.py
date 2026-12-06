# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""ИИ: провайдеры, профили, привязки, задания.

Архитектура:
  - AIProvider   — OpenAI-совместимый эндпоинт (base_url + ключ).
  - AIProfile    — переиспользуемая конфигурация: провайдер + имя модели +
                   system prompt + параметры генерации.
  - AIProfileBinding — куда применяется профиль: к задаче платформы,
                   к конкретному источнику, или как дефолт организации.
  - AIJob        — выполненное/выполняемое задание ИИ.
"""
from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from django.conf import settings
from django.db import models
import base64
import hashlib

from apps.tenancy.models import TenantModel


def _derive(secret: str) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest()))


def _fernet():
    """Шифруем ключом AI_ENCRYPTION_KEY. Расшифровывать умеем и старым,
    производным от SECRET_KEY, чтобы не потерять ранее сохранённые ключи."""
    legacy = _derive(settings.SECRET_KEY)
    key = getattr(settings, "AI_ENCRYPTION_KEY", "")
    return MultiFernet([_derive(key), legacy]) if key else legacy


class AIProvider(TenantModel):
    """Один OpenAI-совместимый эндпоинт.

    Используем стандарт OpenAI chat/completions, значит base_url
    должен оканчиваться корнем v1-API (например, https://api.visgpt.ru/v1).
    """
    name = models.CharField(
        max_length=100,
        help_text="Условное имя: 'VisGPT прод', 'Локальный vLLM' и т. д.")
    base_url = models.URLField(
        help_text="OpenAI-совместимый endpoint, например https://api.visgpt.ru/v1")
    api_key_encrypted = models.TextField(
        blank=True,
        help_text="Зашифрованный API-ключ. В интерфейсе показывается только маска.")
    default_model = models.CharField(
        max_length=200, blank=True,
        help_text="Имя модели по умолчанию. Используется в кнопке «Пингануть» "
                  "и как подсказка при создании профилей.")
    extra_headers = models.JSONField(default=dict, blank=True)
    timeout_s = models.PositiveIntegerField(default=60)
    enabled = models.BooleanField(default=True)

    class Meta:
        unique_together = [("organization", "name")]
        ordering = ["name"]

    def __str__(self):
        return self.name

    # ----- работа с ключом -----
    def set_api_key(self, raw: str):
        if not raw:
            self.api_key_encrypted = ""
            return
        self.api_key_encrypted = _fernet().encrypt(raw.encode()).decode()

    def get_api_key(self) -> str:
        if not self.api_key_encrypted:
            return ""
        try:
            return _fernet().decrypt(self.api_key_encrypted.encode()).decode()
        except (InvalidToken, ValueError):
            return ""

    @property
    def has_key(self) -> bool:
        return bool(self.api_key_encrypted)


class AIProfile(TenantModel):
    """Конфигурация использования провайдера для конкретной задачи.

    Один провайдер может иметь несколько профилей: «быстрая классификация»,
    «большая сводка», «обогащение событий» — с разными моделями и промптами.
    """
    class TaskKind(models.TextChoices):
        SUMMARIZE_INCIDENT = "summarize_incident", "Сводка инцидента"
        CLASSIFY_EVENT     = "classify_event",     "Классификация события"
        CLASSIFY_ALERT     = "classify_alert",     "Классификация оповещения"
        SCORE_ANOMALY      = "score_anomaly",      "Оценка аномалии"
        TRIAGE_SUGGEST     = "triage_suggest",     "Подсказка реагирования"
        ENRICH_EVENT       = "enrich_event",       "Обогащение события"
        GENERIC            = "generic",            "Произвольная задача"

    name = models.CharField(max_length=100)
    provider = models.ForeignKey(AIProvider, on_delete=models.CASCADE,
                                 related_name="profiles")
    model_name = models.CharField(
        max_length=200,
        help_text="Имя модели так, как его знает провайдер: "
                  "'visgpt-pro', 'yandexgpt/latest', 'gpt-4o-mini' и т. п.")
    task_kind = models.CharField(
        max_length=30, choices=TaskKind.choices,
        default=TaskKind.GENERIC,
        help_text="К какой задаче ИСОБ относится этот профиль.")
    system_prompt = models.TextField(
        blank=True,
        help_text="System-сообщение, которое будет передано модели перед запросом.")
    temperature = models.FloatField(default=0.2)
    max_tokens = models.PositiveIntegerField(default=1024)
    enabled = models.BooleanField(default=True)

    class Meta:
        unique_together = [("organization", "name")]
        ordering = ["name"]

    def __str__(self):
        return f"{self.name} → {self.provider.name}:{self.model_name}"


class AIProfileBinding(TenantModel):
    """Куда применяется профиль.

    Воркер при выборе профиля для задачи ищет в таком порядке:
      1) scope=source + source=X    (самое специфичное)
      2) scope=platform_task + task_kind=Y
      3) scope=organization_default (общий дефолт на организацию)
    Побеждает большее priority при равенстве specificity.
    """
    class Scope(models.TextChoices):
        PLATFORM_TASK        = "platform_task",        "Задача платформы"
        SOURCE               = "source",               "Источник данных"
        ORGANIZATION_DEFAULT = "organization_default", "Дефолт организации"

    profile = models.ForeignKey(AIProfile, on_delete=models.CASCADE,
                                related_name="bindings")
    scope = models.CharField(max_length=30, choices=Scope.choices)
    task_kind = models.CharField(
        max_length=30, choices=AIProfile.TaskKind.choices,
        blank=True,
        help_text="Обязательно для scope=platform_task")
    source = models.ForeignKey(
        "sources.Source", on_delete=models.CASCADE,
        null=True, blank=True, related_name="ai_bindings",
        help_text="Обязательно для scope=source")
    priority = models.PositiveIntegerField(default=10)
    enabled = models.BooleanField(default=True)

    class Meta:
        ordering = ["-priority", "id"]
        indexes = [
            models.Index(fields=["organization", "scope", "task_kind"]),
            models.Index(fields=["organization", "scope", "source"]),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["organization", "scope", "task_kind"],
                condition=models.Q(scope="platform_task"),
                name="uniq_binding_platform_task",
            ),
            models.UniqueConstraint(
                fields=["organization", "source"],
                condition=models.Q(scope="source"),
                name="uniq_binding_source",
            ),
            models.UniqueConstraint(
                fields=["organization"],
                condition=models.Q(scope="organization_default"),
                name="uniq_binding_org_default",
            ),
        ]

    def __str__(self):
        bits = [self.get_scope_display()]
        if self.task_kind:
            bits.append(dict(AIProfile.TaskKind.choices).get(
                self.task_kind, self.task_kind))
        if self.source_id:
            bits.append(f"source={self.source_id}")
        return " · ".join(bits) + f" → {self.profile.name}"


class AIJob(TenantModel):
    class Status(models.TextChoices):
        QUEUED = "queued", "В очереди"
        RUN    = "run",    "Выполняется"
        DONE   = "done",   "Готово"
        FAIL   = "fail",   "Ошибка"

    type = models.CharField(max_length=30,
                            help_text="summarize_incident | classify_event | ...")
    object_type = models.CharField(max_length=30)
    object_id = models.BigIntegerField()
    status = models.CharField(max_length=10, choices=Status.choices,
                              default=Status.QUEUED)
    profile = models.ForeignKey(AIProfile, on_delete=models.SET_NULL,
                                null=True, blank=True, related_name="jobs")
    payload = models.JSONField(default=dict)
    result = models.JSONField(default=dict, blank=True)
    worker_id = models.CharField(max_length=100, blank=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    duration_ms = models.PositiveIntegerField(default=0)
    tokens_prompt = models.PositiveIntegerField(default=0)
    tokens_completion = models.PositiveIntegerField(default=0)
    error = models.TextField(blank=True)

    class Meta:
        indexes = [models.Index(fields=["organization", "-created_at"]),
                   models.Index(fields=["status"])]
        ordering = ["-created_at"]
