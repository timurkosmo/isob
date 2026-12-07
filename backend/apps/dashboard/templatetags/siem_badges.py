# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Бейджи критичности и состояния. Цвета и подписи в одном месте."""
from django import template
from django.utils.html import format_html

register = template.Library()

SEVERITY = {
    "critical": ("bg-red-100 text-red-800",       "Критично", "Крит."),
    "high":     ("bg-orange-100 text-orange-800", "Высоко",   "Высок."),
    "medium":   ("bg-amber-100 text-amber-800",   "Средне",   "Средн."),
    "low":      ("bg-slate-100 text-slate-600",   "Низко",    "Низк."),
}

STATE = {
    "ok":      ("bg-green-100 text-green-800", "ok"),
    "delay":   ("bg-amber-100 text-amber-800", "задержка"),
    "no_data": ("bg-rose-100 text-rose-800",   "нет данных"),
    "error":   ("bg-red-100 text-red-800",     "ошибки"),
}


@register.simple_tag
def severity_badge(value, short=False):
    cls, full, abbr = SEVERITY.get(value, SEVERITY["low"])
    return format_html('<span class="{} py-0.5 rounded {} text-xs">{}</span>',
                       "px-1.5" if short else "px-2", cls, abbr if short else full)


@register.simple_tag
def state_badge(value):
    cls, label = STATE.get(value, STATE["error"])
    return format_html('<span class="px-2 py-0.5 rounded {} text-xs">{}</span>', cls, label)


ASSET_STATUS = {
    "confirmed": ("bg-green-100 text-green-800", "Подтверждён"),
    "observed":  ("bg-blue-100 text-blue-800",   "Обнаружен"),
    "ignored":   ("bg-slate-100 text-slate-600", "Игнор"),
    "disabled":  ("bg-red-100 text-red-700",     "Отключён"),
}


@register.simple_tag
def asset_status_badge(value):
    cls, label = ASSET_STATUS.get(value, ASSET_STATUS["ignored"])
    return format_html('<span class="px-2 py-0.5 rounded {} text-xs">{}</span>', cls, label)
