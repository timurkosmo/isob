# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django import template
register = template.Library()


@register.filter
def split(value, sep=","):
    if value is None:
        return []
    return [s.strip() for s in str(value).split(sep)]


from django import template as _t
from apps.dashboard.section_help import SECTIONS as _SECTIONS

@register.simple_tag
def help_section(key):
    return _SECTIONS.get(key, {"title": key, "what": "", "how": []})


from urllib.parse import urlencode

@register.simple_tag(takes_context=True)
def filter_url(context, **overrides):
    """Строит URL текущей страницы, заменяя/добавляя/удаляя GET-параметры.

    Сохраняет ВСЕ значения multi-value параметров (status=200&status=404).
    Переданный override заменяет значение полностью (даже если их несколько).
    Пустое значение — удаление. 'page' всегда сбрасывается.
    """
    request = context["request"]
    # Собираем list-of-tuples, сохраняя все значения
    pairs = []
    overridden = {k for k, v in overrides.items()}
    for k in request.GET:
        if k == "page" or k in overridden:
            continue
        for v in request.GET.getlist(k):
            pairs.append((k, v))
    for k, v in overrides.items():
        if v in (None, ""):
            continue
        if isinstance(v, (list, tuple)):
            for vv in v:
                pairs.append((k, vv))
        else:
            pairs.append((k, v))
    qs = urlencode(pairs)
    return f"{request.path}?{qs}" if qs else request.path


import json as _json
from django.utils.safestring import mark_safe as _mark_safe

@register.filter(name="jsonify")
def jsonify(value):
    """Сериализация в JS-литерал для Alpine.
    None → []
    строка → [строка]
    список/кортеж → как есть
    """
    if value in (None, "", []):
        data = []
    elif isinstance(value, (list, tuple)):
        data = list(value)
    else:
        data = [str(value)]
    return _mark_safe(_json.dumps(data, ensure_ascii=False))


@register.filter(name="group_options")
def group_options(groups):
    return [(g.slug, g.name) for g in groups]


@register.filter(name="tag_options")
def tag_options(tags):
    return [(t, t) for t in tags]


@register.filter(name="simple_options")
def simple_options(items):
    """Из списка строк делает [(x, x), ...]"""
    return [(x, x) for x in items]


@register.filter
def get_item(d, key):
    """Доступ к элементу словаря по ключу из шаблона."""
    if d is None:
        return None
    try:
        return d.get(key)
    except AttributeError:
        return None


@register.filter
def age_short(dt):
    """Короткая форма 'сколько прошло': 2д, 5ч, 30м."""
    if not dt:
        return "—"
    from django.utils import timezone
    now = timezone.now()
    delta = now - dt
    secs = int(delta.total_seconds())
    if secs < 60:
        return f"{secs}с"
    if secs < 3600:
        return f"{secs // 60}м"
    if secs < 86400:
        return f"{secs // 3600}ч"
    return f"{secs // 86400}д"
