# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django import template
from django.urls import reverse, NoReverseMatch

register = template.Library()


@register.simple_tag
def nav_url(url_name):
    try:
        return reverse(url_name)
    except NoReverseMatch:
        return "#"


@register.simple_tag(takes_context=True)
def nav_active(context, url_name):
    request = context["request"]
    try:
        url = reverse(url_name)
    except NoReverseMatch:
        return False
    if url == "/":
        return request.path == url
    return request.path == url or request.path.startswith(url)


@register.simple_tag(takes_context=True)
def has_perm(context, perm):
    return _has(context["request"], perm)


def _has(request, perm: str) -> bool:
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return False
    if getattr(user, "is_platform_staff", False):
        return True
    m = getattr(request, "membership", None)
    return bool(m and m.has_perm(perm))


# ---------- боковое меню ----------
# (url, подпись, иконка, право, счётчик, цвет счётчика)
# право "platform_staff" - только сотрудники платформы
MENU = [
    ("dashboard",         "Дашборд",             "dashboard",    None,             None,                   None),
    ("events:list",       "События",             "events",       None,             None,                   None),
    ("alerts:list",       "Оповещения",          "alerts",       None,             "alerts_high",          "red"),
    ("incidents:list",    "Инциденты",           "incidents",    None,             "incidents_open",       "blue"),
    ("ai:list",           "ИИ-аналитика",        "ai",           "view_ai",        "ai_fail",              "amber"),
    ("reports:list",      "Отчёты",              "reports",      None,             None,                   None),
    ("assets:list",       "Активы",              "assets",       None,             None,                   None),
    ("sources:list",      "Источники",           "sources",      "manage_sources", None,                   None),
    ("integrations:list", "Интеграции",          "integrations", "manage_sources", "integrations_problem", "rose"),
    ("rules:list",        "Правила обнаружения", "rules",        "manage_rules",   None,                   None),
    ("signatures:feeds",  "Базы сигнатур",       "signatures",   "manage_rules",   None,                   None),
    ("lists:list",        "Табличные списки",    "lists",        "manage_lists",   None,                   None),
    ("accounts:org_list", "Организации",         "orgs",         "platform_staff", None,                   None),
    ("admin_panel:home",  "Администрирование",   "admin",        "manage_org",     None,                   None),
]

COUNTER_STYLE = {
    "red":   "bg-red-100 text-red-700",
    "blue":  "bg-blue-100 text-blue-700",
    "amber": "bg-amber-100 text-amber-700",
    "rose":  "bg-rose-100 text-rose-700",
}
COUNTER_TITLE = {
    "alerts_high":          "Необработанных критичных и высоких за 7 дней",
    "incidents_open":       "Открытых инцидентов",
    "ai_fail":              "Ошибок ИИ за 24 часа",
    "integrations_problem": "Проблемных интеграций",
}


@register.simple_tag(takes_context=True)
def sidebar_menu(context):
    request = context["request"]
    counters = context.get("menu_counters") or {}
    items = []
    for url_name, label, icon, perm, counter, color in MENU:
        if perm == "platform_staff":
            if not getattr(request.user, "is_platform_staff", False):
                continue
        elif perm and not _has(request, perm):
            continue
        try:
            url = reverse(url_name)
        except NoReverseMatch:
            continue
        items.append({
            "url": url, "label": label, "icon": icon,
            "active": request.path == url if url == "/" else request.path.startswith(url),
            "count": counters.get(counter, 0) if counter else 0,
            "count_cls": COUNTER_STYLE.get(color, ""),
            "count_title": COUNTER_TITLE.get(counter, ""),
        })
    return items
