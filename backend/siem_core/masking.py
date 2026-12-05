# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Маскирование чувствительных полей перед записью и отправкой в ИИ."""
import re

_PATTERNS = [
    (re.compile(r"(password=)[^&\s]+", re.I),      r"\1***"),
    (re.compile(r"(token=)[^&\s]+", re.I),         r"\1***"),
    (re.compile(r"(authorization:\s*)\S+", re.I),  r"\1***"),
    (re.compile(r"(cookie:\s*)[^\r\n]+", re.I),    r"\1***"),
    (re.compile(r"\b\d{16}\b"),                    "***card***"),
]


def mask(text: str) -> str:
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    return text
