# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import admin
from .models import AIProvider, AIProfile, AIProfileBinding, AIJob


@admin.register(AIProvider)
class AIProviderAdmin(admin.ModelAdmin):
    list_display = ("name", "organization", "base_url", "has_key", "enabled")
    list_filter  = ("organization", "enabled")
    search_fields = ("name", "base_url")
    autocomplete_fields = ("organization",)
    exclude = ("api_key_encrypted",)

    def has_key(self, obj):
        return bool(obj.api_key_encrypted)
    has_key.boolean = True
    has_key.short_description = "Ключ задан"


@admin.register(AIProfile)
class AIProfileAdmin(admin.ModelAdmin):
    list_display = ("name", "organization", "provider", "model_name",
                    "task_kind", "enabled")
    list_filter  = ("organization", "task_kind", "enabled")
    search_fields = ("name", "model_name")
    autocomplete_fields = ("organization", "provider")


@admin.register(AIProfileBinding)
class AIProfileBindingAdmin(admin.ModelAdmin):
    list_display = ("profile", "organization", "scope",
                    "task_kind", "source", "priority", "enabled")
    list_filter  = ("organization", "scope", "task_kind", "enabled")
    autocomplete_fields = ("organization", "profile", "source")


@admin.register(AIJob)
class AIJobAdmin(admin.ModelAdmin):
    list_display = ("id", "organization", "type", "object_type",
                    "object_id", "status", "duration_ms",
                    "tokens_prompt", "tokens_completion", "created_at")
    list_filter  = ("organization", "type", "status")
    date_hierarchy = "created_at"
    readonly_fields = ("tokens_prompt", "tokens_completion",
                       "duration_ms", "started_at", "finished_at")
