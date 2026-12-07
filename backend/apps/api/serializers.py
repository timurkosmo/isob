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
    """Правило обнаружения, по которому создано оповещение."""
    class Meta:
        model = Rule
        fields = ["id", "slug", "name"]


class AssetRef(serializers.ModelSerializer):
    """Защищаемый актив."""
    class Meta:
        model = Asset
        fields = ["id", "name", "kind"]


class AlertSerializer(serializers.ModelSerializer):
    """Оповещение - результат срабатывания правила обнаружения."""
    organization = serializers.CharField(source="organization.slug", read_only=True,
                                         help_text="Идентификатор (slug) организации")
    rule = RuleRef(read_only=True, help_text="Сработавшее правило")
    asset = AssetRef(read_only=True, help_text="Актив, на котором произошло событие")

    class Meta:
        model = Alert
        fields = ["id", "created_at", "updated_at", "organization", "severity", "status",
                  "rule", "asset", "subject_ip", "subject_user", "evidence_count", "note"]
        extra_kwargs = {
            "subject_ip": {"help_text": "IP-адрес источника атаки (source.ip события)"},
            "subject_user": {"help_text": "Логин из события (user.name)"},
            "evidence_count": {"help_text": "Число событий в основании, для пороговых правил - значение счётчика"},
            "note": {"help_text": "Детали срабатывания, комментарий аналитика, результат ИИ-классификации"},
        }


class IncidentSerializer(serializers.ModelSerializer):
    """Инцидент - расследование, объединяющее оповещения и активы."""
    organization = serializers.CharField(source="organization.slug", read_only=True,
                                         help_text="Идентификатор (slug) организации")
    assignee = serializers.SerializerMethodField(help_text="Логин ответственного или null")
    assets = AssetRef(many=True, read_only=True, help_text="Затронутые активы")
    alert_ids = serializers.SerializerMethodField(help_text="ID привязанных оповещений")

    class Meta:
        model = Incident
        fields = ["id", "number", "organization", "title", "description", "category",
                  "status", "priority", "assignee", "assets", "alert_ids",
                  "created_at", "updated_at", "closed_at", "close_reason", "close_comment"]
        extra_kwargs = {
            "number": {"help_text": "Номер вида INC-2026-0042"},
            "close_reason": {"help_text": "Итог закрытия: confirmed, mitigated, duplicate, false"},
        }

    def get_assignee(self, obj) -> str | None:
        return obj.assignee.username if obj.assignee else None

    def get_alert_ids(self, obj) -> list[int]:
        # привязанные оповещения хранятся в таймлайне, timeline подгружен prefetch
        return [t.payload["alert_id"] for t in obj.timeline.all()
                if t.kind == "alert" and t.payload.get("alert_id")]
