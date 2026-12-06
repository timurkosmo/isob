# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Расшифровка ключей провайдеров. Повторяет логику backend/apps/ai/models.py."""
import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken, MultiFernet


def _derive(secret: str) -> Fernet:
    return Fernet(base64.urlsafe_b64encode(hashlib.sha256(secret.encode()).digest()))


def _fernet():
    legacy = _derive(os.environ.get("DJANGO_SECRET_KEY", ""))
    key = os.environ.get("AI_ENCRYPTION_KEY", "")
    return MultiFernet([_derive(key), legacy]) if key else legacy


def decrypt_key(encrypted: str) -> str:
    if not encrypted:
        return ""
    try:
        return _fernet().decrypt(encrypted.encode()).decode()
    except (InvalidToken, ValueError):
        return ""
