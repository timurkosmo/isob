# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import admin
from .models import Source

@admin.register(Source)
class SourceAdmin(admin.ModelAdmin):
    list_display  = ("name", "organization", "kind", "parser", "enabled", "is_builtin")
    list_filter   = ("organization", "kind", "enabled", "is_builtin")
    search_fields = ("name",)
    autocomplete_fields = ("organization",)
