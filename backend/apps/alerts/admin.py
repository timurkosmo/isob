# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import admin
from .models import Alert


@admin.register(Alert)
class AlertAdmin(admin.ModelAdmin):
    list_display  = ("id", "organization", "severity", "status", "rule",
                     "asset", "subject_ip", "subject_user", "created_at")
    list_filter   = ("organization", "severity", "status", "source_kind")
    search_fields = ("subject_ip", "subject_user", "rule__name", "asset__name")
    autocomplete_fields = ("organization", "rule", "asset")
    list_select_related = ("organization", "rule", "asset")
    date_hierarchy = "created_at"
