from django.contrib import admin
from .models import Source

@admin.register(Source)
class SourceAdmin(admin.ModelAdmin):
    list_display  = ("name", "organization", "kind", "parser", "enabled", "is_builtin")
    list_filter   = ("organization", "kind", "enabled", "is_builtin")
    search_fields = ("name",)
    autocomplete_fields = ("organization",)
