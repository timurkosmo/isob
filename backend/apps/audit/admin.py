# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import admin
from .models import AuditEntry


@admin.register(AuditEntry)
class AuditEntryAdmin(admin.ModelAdmin):
    list_display  = ("created_at", "organization_id", "user_id", "action",
                     "object_type", "object_id")
    list_filter   = ("action", "object_type")
    search_fields = ("action", "object_type", "object_id")
    readonly_fields = ("created_at", "organization_id", "user_id", "action",
                       "object_type", "object_id", "payload")
    date_hierarchy = "created_at"

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False
