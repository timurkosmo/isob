from django.contrib import admin
from .models import Channel


@admin.register(Channel)
class ChannelAdmin(admin.ModelAdmin):
    list_display = ("name", "organization", "kind", "enabled")
    list_filter  = ("organization", "kind", "enabled")
    autocomplete_fields = ("organization",)
