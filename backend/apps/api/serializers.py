# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Формат оповещений и инцидентов в REST API."""
from rest_framework import serializers

from apps.alerts.models import Alert
from apps.assets.models import Asset
from apps.incidents.models import Incident
from apps.rules.models import Rule


class RuleRef(serializers.ModelSerializer):
    class Meta:
        model = Rule
        fields = ["id", "slug", "name"]


class AssetRef(serializers.ModelSerializer):
    class Meta:
        model = Asset
        fields = ["id", "name", "kind"]


class AlertSerializer(serializers.ModelSerializer):
    organization = serializers.CharField(source="organization.slug", read_only=True)
    rule = RuleRef(read_only=True)
    asset = AssetRef(read_only=True)

    class Meta:
        model = Alert
        fields = ["id", "created_at", "updated_at", "organization", "severity", "status",
                  "rule", "asset", "subject_ip", "subject_user", "evidence_count", "note"]


class IncidentSerializer(serializers.ModelSerializer):
    organization = serializers.CharField(source="organization.slug", read_only=True)
    assignee = serializers.SerializerMethodField()
    assets = AssetRef(many=True, read_only=True)
    alert_ids = serializers.SerializerMethodField()

    class Meta:
        model = Incident
        fields = ["id", "number", "title", "description", "category", "status", "priority",
                  "assignee", "assets", "alert_ids", "created_at", "updated_at",
                  "closed_at", "close_reason", "close_comment"]

    def get_assignee(self, obj) -> str | None:
        return obj.assignee.username if obj.assignee else None

    def get_alert_ids(self, obj) -> list[int]:
        # привязанные оповещения хранятся в таймлайне, timeline подгружен prefetch
        return [t.payload["alert_id"] for t in obj.timeline.all()
                if t.kind == "alert" and t.payload.get("alert_id")]
