# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Смена статуса актива вместе с его интеграциями.

Отключение актива выключает его включённые интеграции и помечает их
disabled_by_asset. При любом другом статусе помеченные интеграции
включаются обратно. Выключенные вручную не трогаем.
"""
from django.db import transaction
from django.utils import timezone

from apps.integrations.models import Integration
from .models import Asset


@transaction.atomic
def set_assets_status(assets_qs, new_status):
    """Возвращает (изменено активов, выключено интеграций, включено интеграций)."""
    ids = list(assets_qs.exclude(status=new_status).values_list("id", flat=True))
    if not ids:
        return 0, 0, 0
    now = timezone.now()
    Asset.objects.filter(id__in=ids).update(status=new_status, updated_at=now)
    integ = Integration.objects.filter(asset_id__in=ids)
    off = on = 0
    if new_status == Asset.Status.DISABLED:
        off = integ.filter(enabled=True).update(
            enabled=False, disabled_by_asset=True, updated_at=now)
    else:
        on = integ.filter(disabled_by_asset=True).update(
            enabled=True, disabled_by_asset=False, updated_at=now)
    return len(ids), off, on
