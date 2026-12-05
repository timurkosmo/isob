# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Логика разграничения доступа к активам.

Источник правды — Membership.asset_scope + Membership.asset_group_ids.
Если оба пусты, у пользователя доступ ко всем активам организации.
"""
from apps.assets.models import Asset


def allowed_asset_ids(membership, organization):
    """Возвращает None, если доступ ко всем активам.
    Иначе — set id разрешённых активов."""
    if membership is None:
        return set()
    direct = set(membership.asset_scope or [])
    groups = set(membership.asset_group_ids or [])
    if not direct and not groups:
        return None  # доступ полный
    ids = set(direct)
    if groups:
        ids.update(
            Asset.objects.for_org(organization)
                 .filter(group_id__in=groups)
                 .values_list("id", flat=True))
    return ids


def filter_assets(qs, membership, organization):
    allowed = allowed_asset_ids(membership, organization)
    return qs if allowed is None else qs.filter(id__in=allowed)
