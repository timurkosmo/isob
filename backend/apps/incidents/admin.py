# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import admin
from .models import Incident, TimelineEntry


class TimelineInline(admin.TabularInline):
    model = TimelineEntry
    extra = 0
    readonly_fields = ("kind", "occurred_at", "author", "payload")
    can_delete = False


@admin.register(Incident)
class IncidentAdmin(admin.ModelAdmin):
    list_display  = ("number", "title", "organization", "status",
                     "priority", "assignee", "created_at")
    list_filter   = ("organization", "status", "priority", "category")
    search_fields = ("number", "title")
    autocomplete_fields = ("organization", "assignee")
    filter_horizontal = ("assets",)
    date_hierarchy = "created_at"
    inlines = [TimelineInline]
