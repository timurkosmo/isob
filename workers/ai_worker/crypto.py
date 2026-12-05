# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Fernet-расшифровка ключей провайдеров. Повторяет логику backend/apps/ai/models.py."""
import base64
import hashlib
import os
from cryptography.fernet import Fernet, InvalidToken


def _fernet():
    secret = os.environ.get("DJANGO_SECRET_KEY", "")
    raw = hashlib.sha256(secret.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(raw))


def decrypt_key(encrypted: str) -> str:
    if not encrypted:
        return ""
    try:
        return _fernet().decrypt(encrypted.encode()).decode()
    except (InvalidToken, ValueError):
        return ""
