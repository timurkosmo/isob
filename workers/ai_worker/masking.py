# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Маскирование секретов перед отправкой текста во внешнюю модель."""
import re

_PATTERNS = [
    (re.compile(r"((?:password|passwd|pwd)=)[^&\s]+", re.I),   r"\1***"),
    (re.compile(r"((?:token|api[_-]?key|secret)=)[^&\s]+", re.I), r"\1***"),
    (re.compile(r"(authorization:\s*)[^\r\n]+", re.I),          r"\1***"),
    (re.compile(r"(bearer\s+)[A-Za-z0-9._~+/=-]+", re.I),       r"\1***"),
    (re.compile(r"(cookie:\s*)[^\r\n]+", re.I),                 r"\1***"),
    (re.compile(r"\b\d{4}([ -]?)\d{4}\1\d{4}\1\d{4}\b"),         "***card***"),
]


def mask(text: str) -> str:
    for pat, repl in _PATTERNS:
        text = pat.sub(repl, text)
    return text
