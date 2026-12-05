# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import admin
from .models import Rule, RuleVersion


class RuleVersionInline(admin.TabularInline):
    model = RuleVersion
    extra = 0
    readonly_fields = ("version", "created_at", "author")


@admin.register(Rule)
class RuleAdmin(admin.ModelAdmin):
    list_display  = ("slug", "name", "organization", "severity",
                     "kind", "state", "version")
    list_filter   = ("organization", "severity", "state", "kind")
    search_fields = ("slug", "name")
    autocomplete_fields = ("organization",)
    inlines = [RuleVersionInline]
