# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Реестры плагинов: парсеры, обогатители, детекторы, уведомители, хранилища.

Плагин регистрируется декоратором. Воркер при старте импортирует пакет
плагинов и получает заполненный реестр.
"""
from typing import Callable, TypeVar

T = TypeVar("T")


class Registry(dict):
    def register(self, key: str) -> Callable[[T], T]:
        def wrap(cls: T) -> T:
            if key in self:
                raise ValueError(f"Плагин {key} уже зарегистрирован")
            self[key] = cls
            return cls
        return wrap


parsers = Registry()
enrichers = Registry()
detectors = Registry()
notifiers = Registry()
stores = Registry()
