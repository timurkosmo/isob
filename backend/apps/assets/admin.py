# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import admin
from .models import Asset, AssetGroup


@admin.register(AssetGroup)
class AssetGroupAdmin(admin.ModelAdmin):
    list_display = ("name", "slug", "organization", "parent")
    list_filter  = ("organization",)
    search_fields = ("name", "slug")
    autocomplete_fields = ("organization", "parent")
    prepopulated_fields = {"slug": ("name",)}


@admin.register(Asset)
class AssetAdmin(admin.ModelAdmin):
    list_display  = ("name", "organization", "kind", "environment",
                     "criticality", "group", "status", "owner")
    list_filter   = ("organization", "kind", "environment", "status", "group")
    search_fields = ("name", "owner", "team")
    autocomplete_fields = ("organization", "group")
    list_select_related = ("organization", "group")
