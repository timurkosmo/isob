"""Шаблонный тег для сортируемых заголовков таблиц."""
from django import template
from urllib.parse import urlencode

register = template.Library()


@register.simple_tag(takes_context=True)
def sort_link(context, field, label):
    """Выводит ссылку-заголовок с индикатором сортировки.
    
    Использование:
        {% sort_link "created_at" "Время" %}
    """
    request = context["request"]
    current = request.GET.get("sort", "")
    current_field = current.lstrip("-")
    is_desc = current.startswith("-")

    if current_field == field:
        new_sort = field if is_desc else "-" + field
        arrow = " ↑" if is_desc else " ↓"
    else:
        new_sort = "-" + field
        arrow = ""

    params = request.GET.copy()
    params["sort"] = new_sort
    params.pop("page", None)
    qs = urlencode(params, doseq=True)
    url = f"{request.path}?{qs}"

    from django.utils.safestring import mark_safe
    return mark_safe(
        f'<a href="{url}" class="hover:text-slate-900 inline-flex items-center gap-1">'
        f'{label}<span class="text-blue-600 text-xs">{arrow}</span></a>'
    )
