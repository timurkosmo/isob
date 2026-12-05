# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import admin
from .models import Integration

@admin.register(Integration)
class IntegrationAdmin(admin.ModelAdmin):
    list_display  = ("name", "organization", "asset", "source", "transport",
                     "state", "enabled", "last_event_at", "eps")
    list_filter   = ("organization", "source", "transport", "state", "enabled")
    search_fields = ("name",)
    autocomplete_fields = ("organization", "asset", "source")
    readonly_fields = ("token", "last_event_at", "eps", "parse_error_rate")
