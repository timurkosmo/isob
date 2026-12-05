# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import admin
from .models import TableList, ListEntry


class ListEntryInline(admin.TabularInline):
    model = ListEntry
    extra = 0


@admin.register(TableList)
class TableListAdmin(admin.ModelAdmin):
    list_display  = ("name", "organization", "kind", "default_ttl_seconds")
    list_filter   = ("organization", "kind")
    search_fields = ("name",)
    autocomplete_fields = ("organization",)
    inlines = [ListEntryInline]


@admin.register(ListEntry)
class ListEntryAdmin(admin.ModelAdmin):
    list_display  = ("value", "list", "added_by", "created_at", "expires_at")
    list_filter   = ("list",)
    search_fields = ("value",)
    autocomplete_fields = ("list",)
