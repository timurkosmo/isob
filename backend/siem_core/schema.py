# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Единая схема события на основе Elastic Common Schema.

Здесь описаны только используемые поля, чтобы парсеры не придумывали свои.
"""
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional


ECS_FIELDS = {
    "@timestamp":                 "datetime",
    "event.kind":                 "str",
    "event.category":             "str",
    "event.action":               "str",
    "event.outcome":              "str",
    "event.dataset":              "str",
    "organization_id":            "int",
    "asset_id":                   "int",
    "source_id":                  "int",
    "source.ip":                  "str",
    "source.port":                "int",
    "source.geo.country_iso_code":"str",
    "source.geo.city_name":       "str",
    "source.as.number":           "int",
    "destination.ip":             "str",
    "destination.port":           "int",
    "http.request.method":        "str",
    "http.request.bytes":         "int",
    "http.request.referrer":      "str",
    "http.response.status_code":  "int",
    "http.response.bytes":        "int",
    "url.path":                   "str",
    "url.query":                  "str",
    "url.full":                   "str",
    "user_agent.original":        "str",
    "user.name":                  "str",
    "user.id":                    "str",
    "trace.id":                   "str",
}


@dataclass
class NormalizedEvent:
    organization_id: int
    asset_id: Optional[int]
    source_id: int
    timestamp: datetime
    raw: str
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "organization_id": self.organization_id,
            "asset_id": self.asset_id,
            "source_id": self.source_id,
            "@timestamp": self.timestamp.isoformat(),
            "raw": self.raw,
            **self.data,
        }


@dataclass
class ParseError:
    source_id: int
    raw: str
    reason: str
    timestamp: datetime
