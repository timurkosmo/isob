# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Блок «Анализ ИИ» на карточках оповещения, инцидента и события.

Кнопки отправляют POST с заголовком X-ISOB-Ajax: 1 и получают JSON,
затем страница опрашивает /ai/jobs/<id>/status/ до готовности ответа.
Без заголовка (JavaScript выключен) - обычный редирект с сообщением.
"""
from django.contrib import messages
from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.utils import timezone

from .models import AIJob, AIProfile

TASK_LABELS = dict(AIProfile.TaskKind.choices)

# (имя URL, подпись кнопки, задача)
ACTIONS = {
    "alert": [("alerts:ai_classify", "Классифицировать оповещение", "classify_alert"),
              ("alerts:ai_triage", "План реагирования", "triage_suggest")],
    "incident": [("incidents:ai_summary", "Сводка инцидента", "summarize_incident"),
                 ("incidents:ai_triage", "План реагирования", "triage_suggest")],
    "event": [("events:ai_enrich", "Объяснить событие", "enrich_event")],
}


def is_ajax(request):
    return request.headers.get("X-ISOB-Ajax") == "1"


def job_dict(j):
    r = j.result or {}
    return {
        "id": j.id,
        "type": j.type,
        "label": TASK_LABELS.get(j.type, j.type),
        "status": j.status,
        "status_label": j.get_status_display(),
        "done": j.status in (AIJob.Status.DONE, AIJob.Status.FAIL),
        "text": r.get("text") or "",
        "ai_label": r.get("label") or "",
        "error": (j.error or "")[:500],
        "profile": j.profile.name if j.profile else "",
        "model": j.profile.model_name if j.profile else "",
        "created": timezone.localtime(j.created_at).strftime("%d.%m %H:%M:%S"),
        "created_ts": int(j.created_at.timestamp() * 1000),
        "duration_ms": j.duration_ms,
        "tokens": (j.tokens_prompt or 0) + (j.tokens_completion or 0),
        "url": reverse("ai:job_detail", args=[j.id]),
    }


def ai_panel(request, organization_id, object_type, object_id):
    """Контекст шаблона partials/ai_panel.html."""
    from apps.dashboard.templatetags.siem_nav import _has
    jobs = (AIJob.objects.filter(organization_id=organization_id,
                                 object_type=object_type, object_id=object_id)
            .select_related("profile").order_by("-created_at", "-id")[:10])
    actions = ([{"url": reverse(n, args=[object_id]), "label": l, "task": t}
                for n, l, t in ACTIONS.get(object_type, [])]
               if _has(request, "view_ai") else [])
    return {
        "ai_actions": actions,
        "ai_jobs": [job_dict(j) for j in jobs],
        "ai_panel_id": f"ai-{object_type}-{object_id}",
        "ai_status_url": reverse("ai:job_status", args=[0]).replace("/0/", "/__ID__/"),
    }


def ai_response(request, job, err, fallback_url):
    """Ответ кнопки ИИ. job и err вместе - задание уже было создано недавно."""
    if is_ajax(request):
        if job is None:
            return JsonResponse({"ok": False, "error": err})
        return JsonResponse({"ok": True, "job": job_dict(job), "notice": err})
    if job is None:
        messages.error(request, err)
    elif err:
        messages.info(request, err)
    else:
        messages.success(request, f"Задание поставлено в очередь (профиль: {job.profile.name})")
    return redirect(fallback_url)
