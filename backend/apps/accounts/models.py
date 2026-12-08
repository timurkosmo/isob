# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib.auth.models import AbstractUser
from django.db import models


class User(AbstractUser):
    is_platform_staff = models.BooleanField(
        default=False,
        help_text="Видит все организации. Задается вручную.")
    org_selection = models.JSONField(
        default=list, blank=True,
        help_text="Организации, выбранные в шапке. Пусто - все доступные. "
                  "Сохраняется между входами.")


class Organization(models.Model):
    slug = models.SlugField(unique=True)
    name = models.CharField(max_length=200)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["name"]

    def __str__(self):
        return self.name


class Role(models.TextChoices):
    OWNER   = "owner",   "Владелец"
    ADMIN   = "admin",   "Администратор"
    ANALYST = "analyst", "Аналитик"
    VIEWER  = "viewer",  "Наблюдатель"


ROLE_PERMISSIONS = {
    Role.OWNER:   {"manage_org", "manage_members", "manage_rules",
                   "manage_sources", "manage_assets", "manage_lists",
                   "handle_incidents", "close_incidents", "export",
                   "view_ai", "manage_ai"},
    Role.ADMIN:   {"manage_members", "manage_rules", "manage_sources",
                   "manage_assets", "manage_lists", "handle_incidents",
                   "close_incidents", "export", "view_ai", "manage_ai"},
    Role.ANALYST: {"handle_incidents", "close_incidents", "manage_rules",
                   "manage_lists", "export", "view_ai"},
    Role.VIEWER:  {"view_ai", "export"},
}


class Membership(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE, related_name="memberships")
    organization = models.ForeignKey(Organization, on_delete=models.CASCADE,
                                     related_name="memberships")
    role = models.CharField(max_length=20, choices=Role.choices)
    extra_permissions  = models.JSONField(default=list, blank=True)
    denied_permissions = models.JSONField(default=list, blank=True)
    asset_scope = models.JSONField(
        default=list, blank=True,
        help_text="Идентификаторы активов. Пусто — ко всем в организации.")
    asset_group_ids = models.JSONField(
        default=list, blank=True,
        help_text="Идентификаторы групп активов. Доступ ко всем активам групп.")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        unique_together = [("user", "organization")]

    def has_perm(self, perm: str) -> bool:
        if perm in self.denied_permissions:
            return False
        if perm in self.extra_permissions:
            return True
        return perm in ROLE_PERMISSIONS.get(self.role, set())


import secrets


class APIToken(models.Model):
    """Персональный API-токен пользователя, с опциональной привязкой к организации.

    Используется для доступа к REST API и ingest-эндпойнтам. Токен показывается
    пользователю ровно один раз в момент создания.
    """
    user = models.ForeignKey(User, on_delete=models.CASCADE,
                             related_name="api_tokens")
    organization = models.ForeignKey(
        Organization, on_delete=models.CASCADE,
        null=True, blank=True, related_name="api_tokens",
        help_text="Если указана, токен ограничен этой организацией")
    name = models.CharField(max_length=200,
                            help_text="Назначение токена, свободный текст")
    token = models.CharField(max_length=80, unique=True)
    scope = models.JSONField(default=list, blank=True,
                             help_text="Области действия: read, write, ingest...")
    last_used_at = models.DateTimeField(null=True, blank=True)
    created_at   = models.DateTimeField(auto_now_add=True)
    expires_at   = models.DateTimeField(null=True, blank=True)
    revoked_at   = models.DateTimeField(null=True, blank=True)

    class Meta:
        indexes = [models.Index(fields=["token"])]
        ordering = ["-created_at"]

    @classmethod
    def generate(cls):
        return "siem_" + secrets.token_urlsafe(40)

    @property
    def is_active(self):
        from django.utils import timezone
        if self.revoked_at:
            return False
        if self.expires_at and self.expires_at < timezone.now():
            return False
        return True
