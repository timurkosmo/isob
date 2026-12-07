# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from datetime import timedelta

from django.contrib import messages
from django.db import IntegrityError
from django.contrib.auth.decorators import login_required
from django.http import Http404
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_POST

from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped
from apps.sources.models import Source
from siem_core.pagination import paginate

from .models import AIProvider, AIProfile, AIProfileBinding, AIJob
from .client import chat as llm_chat


# ===== Обзор и задания =====

@login_required
@require_perm("view_ai")
def ai_overview(request):
    now = timezone.now()
    last24 = now - timedelta(hours=24)

    qs = scoped(AIJob, request)
    stats = {
        "queued":   qs.filter(status="queued").count(),
        "run":      qs.filter(status="run").count(),
        "done_24h": qs.filter(status="done", created_at__gte=last24).count(),
        "fail_24h": qs.filter(status="fail", created_at__gte=last24).count(),
    }
    by_type = {}
    for row in qs.filter(status="done", created_at__gte=last24).values("type"):
        by_type[row["type"]] = by_type.get(row["type"], 0) + 1

    last_jobs = qs.select_related("profile",
                                   "profile__provider").order_by("-created_at", "-id")[:20]

    providers_count = scoped(AIProvider, request).count()
    profiles_count  = scoped(AIProfile, request).count()
    bindings_count  = scoped(AIProfileBinding, request).count()

    return render(request, "ai/overview.html", {
        "stats": stats,
        "by_type":  by_type,
        "last_jobs": last_jobs,
        "providers_count": providers_count,
        "profiles_count":  profiles_count,
        "bindings_count":  bindings_count,
    })


@login_required
@require_perm("view_ai")
def ai_jobs(request):
    qs = scoped(AIJob, request).select_related("profile", "profile__provider")
    f = {
        "type":         request.GET.getlist("type"),
        "status":       request.GET.getlist("status"),
        "organization": request.GET.getlist("organization"),
    }
    if f["type"]:   qs = qs.filter(type__in=f["type"])
    if f["status"]: qs = qs.filter(status__in=f["status"])
    if f["organization"]:
        qs = qs.filter(organization_id__in=f["organization"])

    page_obj = paginate(request, qs.order_by("-created_at", "-id"), per_page=50)

    job_types = list(qs.values_list("type", flat=True).distinct()[:30])
    job_type_options = [(t, t) for t in sorted(set(job_types))]

    return render(request, "ai/jobs.html", {
        "page_obj":  page_obj,
        "jobs":      page_obj.object_list,
        "filters":   f,
        "job_types": job_type_options,
        "statuses":  AIJob.Status.choices,
    })


@login_required
@require_perm("view_ai")
def ai_job_detail(request, pk):
    job = get_object_or_404(
        scoped(AIJob, request).select_related("profile", "profile__provider"),
        pk=pk)
    return render(request, "ai/job_detail.html", {"job": job})


@login_required
@require_perm("view_ai")
def ai_feedback(request):
    qs = scoped(AIJob, request).filter(status__in=["done", "fail"])
    stats = {}
    for row in qs.values("type", "status"):
        d = stats.setdefault(row["type"], {"done": 0, "fail": 0})
        d[row["status"]] += 1
    return render(request, "ai/feedback.html", {"stats": stats})


# ===== Провайдеры =====

@login_required
@require_perm("view_ai")
def providers_list(request):
    qs = scoped(AIProvider, request).order_by("name")
    f = {
        "q":            request.GET.get("q", ""),
        "organization": request.GET.getlist("organization"),
    }
    if f["q"]:
        qs = qs.filter(name__icontains=f["q"])
    if f["organization"]:
        qs = qs.filter(organization_id__in=f["organization"])

    page_obj = paginate(request, qs, per_page=50)

    return render(request, "ai/providers.html", {
        "page_obj":  page_obj,
        "providers": page_obj.object_list,
        "filters":   f,
    })


@login_required
@require_perm("manage_ai")
def provider_create(request):
    from apps.tenancy.scoping import resolve_target_org
    if request.method == "POST":
        target_org = resolve_target_org(request)
        if not target_org:
            messages.error(request, "Выберите организацию")
            return redirect("ai:provider_create")
        name = request.POST["name"].strip()
        if AIProvider.objects.filter(
                organization=target_org, name=name).exists():
            messages.error(request, f"Провайдер с именем «{name}» уже существует")
            return render(request, "ai/provider_form.html",
                          {"provider": None, "form_data": request.POST})
        p = AIProvider(
            organization=target_org,
            name=name,
            base_url=request.POST["base_url"].strip(),
            default_model=request.POST.get("default_model", "").strip(),
            extra_headers={},
            timeout_s=int(request.POST.get("timeout_s") or 60),
            enabled=request.POST.get("enabled") == "on",
        )
        new_key = request.POST.get("api_key", "").strip()
        if new_key:
            p.set_api_key(new_key)
        try:
            p.save()
        except IntegrityError as ex:
            messages.error(request, f"Ошибка сохранения: {ex}")
            return render(request, "ai/provider_form.html",
                          {"provider": None, "form_data": request.POST})
        messages.success(request, "Провайдер создан")
        return redirect("ai:provider_edit", pk=p.pk)
    return render(request, "ai/provider_form.html", {"provider": None})


@login_required
@require_perm("manage_ai")
def provider_edit(request, pk):
    p = get_object_or_404(scoped(AIProvider, request), pk=pk)
    if request.method == "POST":
        action = request.POST.get("action", "save")
        p.name = request.POST["name"].strip()
        p.base_url = request.POST["base_url"].strip()
        p.default_model = request.POST.get("default_model", "").strip()
        p.timeout_s = int(request.POST.get("timeout_s") or 60)
        p.enabled = request.POST.get("enabled") == "on"
        new_key = request.POST.get("api_key", "").strip()
        if new_key:
            p.set_api_key(new_key)
        elif request.POST.get("clear_key") == "on":
            p.set_api_key("")
        p.save()

        if action == "save_and_ping":
            model = (p.default_model or "").strip()
            if not model:
                messages.error(request, "Укажите «Модель по умолчанию» - пинг выполняется с ней")
                return redirect("ai:provider_edit", pk=p.pk)
            res = llm_chat(
                base_url=p.base_url,
                api_key=p.get_api_key(),
                model=model,
                messages=[
                    {"role": "system", "content": "Ты помощник."},
                    {"role": "user", "content": "Ответь одним словом: работает"},
                ],
                temperature=0.0,
                max_tokens=20,
                extra_headers=p.extra_headers,
                timeout=min(p.timeout_s, 30),
            )
            if res.ok:
                messages.success(request,
                    f"Пинг успешен. Ответ модели: «{res.text[:200]}». "
                    f"Время: {res.duration_ms} мс.")
            else:
                messages.error(request,
                    f"Пинг не удался: {res.error}")
        else:
            messages.success(request, "Сохранено")
        return redirect("ai:provider_edit", pk=p.pk)
    return render(request, "ai/provider_form.html", {"provider": p})


@login_required
@require_perm("manage_ai")
@require_POST
def provider_delete(request, pk):
    p = get_object_or_404(scoped(AIProvider, request), pk=pk)
    if p.profiles.exists():
        messages.error(request,
            f"У провайдера {p.profiles.count()} профилей. Сначала удалите их.")
    else:
        p.delete()
        messages.success(request, "Провайдер удалён")
    return redirect("ai:providers")


# ===== Профили =====

@login_required
@require_perm("view_ai")
def profiles_list(request):
    qs = scoped(AIProfile, request).select_related("provider").order_by("name")
    f = {
        "q":            request.GET.get("q", ""),
        "task_kind":    request.GET.getlist("task_kind"),
        "organization": request.GET.getlist("organization"),
    }
    if f["q"]:
        qs = qs.filter(name__icontains=f["q"])
    if f["task_kind"]:
        qs = qs.filter(task_kind__in=f["task_kind"])
    if f["organization"]:
        qs = qs.filter(organization_id__in=f["organization"])

    page_obj = paginate(request, qs, per_page=50)

    return render(request, "ai/profiles.html", {
        "page_obj":   page_obj,
        "profiles":   page_obj.object_list,
        "filters":    f,
        "task_kinds": AIProfile.TaskKind.choices,
    })


def _profile_context(request):
    return {
        "providers": scoped(AIProvider, request).filter(enabled=True).order_by("name"),
        "task_kinds": AIProfile.TaskKind.choices,
    }


@login_required
@require_perm("manage_ai")
def profile_create(request):
    from apps.tenancy.scoping import resolve_target_org
    if request.method == "POST":
        target_org = resolve_target_org(request)
        if not target_org:
            messages.error(request, "Выберите организацию")
            return redirect("ai:profile_create")
        provider = get_object_or_404(
            AIProvider.objects.filter(organization=target_org),
            pk=request.POST["provider"])
        prof = AIProfile.objects.create(
            organization=target_org,
            provider=provider,
            name=request.POST["name"].strip(),
            model_name=request.POST["model_name"].strip(),
            task_kind=request.POST.get("task_kind", "generic"),
            system_prompt=request.POST.get("system_prompt", ""),
            temperature=float(request.POST.get("temperature") or 0.2),
            max_tokens=int(request.POST.get("max_tokens") or 1024),
            enabled=request.POST.get("enabled") == "on",
        )
        messages.success(request, "Профиль создан")
        return redirect("ai:profile_edit", pk=prof.pk)
    return render(request, "ai/profile_form.html",
                  {"profile": None, **_profile_context(request)})


@login_required
@require_perm("manage_ai")
def profile_edit(request, pk):
    prof = get_object_or_404(scoped(AIProfile, request), pk=pk)
    if request.method == "POST":
        action = request.POST.get("action", "save")
        prof.name = request.POST["name"].strip()
        prof.provider = get_object_or_404(
            scoped(AIProvider, request), pk=request.POST["provider"])
        prof.model_name = request.POST["model_name"].strip()
        prof.task_kind = request.POST.get("task_kind", "generic")
        prof.system_prompt = request.POST.get("system_prompt", "")
        prof.temperature = float(request.POST.get("temperature") or 0.2)
        prof.max_tokens = int(request.POST.get("max_tokens") or 1024)
        prof.enabled = request.POST.get("enabled") == "on"
        prof.save()

        if action == "save_and_test":
            user_msg = request.POST.get("test_message", "").strip() \
                       or "Ответь одним словом: работает"
            msgs = []
            if prof.system_prompt:
                msgs.append({"role": "system", "content": prof.system_prompt})
            msgs.append({"role": "user", "content": user_msg})
            res = llm_chat(
                base_url=prof.provider.base_url,
                api_key=prof.provider.get_api_key(),
                model=prof.model_name,
                messages=msgs,
                temperature=prof.temperature,
                max_tokens=min(prof.max_tokens, 300),
                extra_headers=prof.provider.extra_headers,
                timeout=min(prof.provider.timeout_s, 60),
            )
            if res.ok:
                messages.success(request,
                    f"Тест пройден. Модель вернула {res.tokens_completion} токенов "
                    f"за {res.duration_ms} мс.")
                request.session["ai_test_result"] = {
                    "text": res.text,
                    "model": res.model,
                    "tokens_prompt": res.tokens_prompt,
                    "tokens_completion": res.tokens_completion,
                    "duration_ms": res.duration_ms,
                }
            else:
                messages.error(request, f"Тест не пройден: {res.error}")
                request.session.pop("ai_test_result", None)
        else:
            messages.success(request, "Сохранено")
        return redirect("ai:profile_edit", pk=prof.pk)

    test_result = request.session.pop("ai_test_result", None)
    return render(request, "ai/profile_form.html", {
        "profile": prof,
        "test_result": test_result,
        **_profile_context(request),
    })


@login_required
@require_perm("manage_ai")
@require_POST
def profile_delete(request, pk):
    prof = get_object_or_404(scoped(AIProfile, request), pk=pk)
    if prof.bindings.exists():
        messages.error(request,
            f"У профиля {prof.bindings.count()} привязок. Сначала удалите их.")
    else:
        prof.delete()
        messages.success(request, "Профиль удалён")
    return redirect("ai:profiles")


# ===== Мастер: быстрое создание стандартных профилей =====

STANDARD_PROFILES = [
    {
        "slug": "summarize_incident",
        "name": "Сводка инцидента",
        "task_kind": "summarize_incident",
        "temperature": 0.2,
        "max_tokens": 1024,
        "system_prompt": (
            "Ты аналитик центра мониторинга информационной безопасности (SOC). "
            "Готовишь краткую техническую сводку инцидента для руководителя смены. "
            "Пиши строго по-русски, деловым языком, без эмодзи.\n\n"
            "Структура ответа:\n"
            "1. Суть инцидента (1-2 предложения)\n"
            "2. Ключевые признаки (bullet-список)\n"
            "3. Затронутые активы\n"
            "4. Рекомендации по реагированию (bullet-список)\n"
            "5. Оценка уровня угрозы: низкий / средний / высокий / критический"
        ),
    },
    {
        "slug": "classify_alert",
        "name": "Классификация оповещений",
        "task_kind": "classify_alert",
        "temperature": 0.0,
        "max_tokens": 100,
        "system_prompt": (
            "Ты классификатор оповещений SIEM. Прочитай описание оповещения "
            "и верни строго один из вариантов:\n"
            "- true_positive — реальная атака\n"
            "- false_positive — ложное срабатывание\n"
            "- benign — легитимная активность\n"
            "- unknown — недостаточно данных\n\n"
            "Формат ответа: один из этих идентификаторов, затем через двоеточие "
            "короткое пояснение (1 предложение)."
        ),
    },
    {
        "slug": "classify_event",
        "name": "Классификация событий",
        "task_kind": "classify_event",
        "temperature": 0.0,
        "max_tokens": 80,
        "system_prompt": (
            "Классифицируй событие ИБ по категории: "
            "auth / network / web / endpoint / policy / system / other. "
            "Ответь одним словом (идентификатором категории)."
        ),
    },
    {
        "slug": "score_anomaly",
        "name": "Оценка аномалии",
        "task_kind": "score_anomaly",
        "temperature": 0.0,
        "max_tokens": 60,
        "system_prompt": (
            "Ты оцениваешь степень аномальности события в контексте "
            "обычной активности актива. Верни число от 0.0 до 1.0 "
            "(1.0 — максимально аномально) и короткое обоснование."
        ),
    },
    {
        "slug": "triage_suggest",
        "name": "Подсказка реагирования",
        "task_kind": "triage_suggest",
        "temperature": 0.3,
        "max_tokens": 400,
        "system_prompt": (
            "Ты помощник аналитика SOC. На основе описания оповещения "
            "предложи 3-5 конкретных шагов для подтверждения инцидента "
            "и его локализации. Ответь нумерованным списком."
        ),
    },
    {
        "slug": "enrich_event",
        "name": "Обогащение событий",
        "task_kind": "enrich_event",
        "temperature": 0.0,
        "max_tokens": 200,
        "system_prompt": (
            "Ты обогатитель событий SIEM. Получишь на вход JSON с событием. "
            "Верни краткое описание на русском: что произошло, подозрительно ли, "
            "требует ли внимания аналитика. 2-4 предложения."
        ),
    },
]


# задачи для автоматической обработки потока, из интерфейса не вызываются
UNUSED_TASKS = {"classify_event", "score_anomaly"}
for _t in STANDARD_PROFILES:
    _t["used"] = _t["task_kind"] not in UNUSED_TASKS


@login_required
@require_perm("manage_ai")
def profiles_wizard(request):
    if request.method == "POST":
        provider = get_object_or_404(
            scoped(AIProvider, request), pk=request.POST["provider"])
        model_name = request.POST["model_name"].strip()
        prefix = request.POST.get("name_prefix", "").strip()

        selected_slugs = request.POST.getlist("templates")
        created = 0
        skipped = 0
        for tpl in STANDARD_PROFILES:
            if tpl["slug"] not in selected_slugs:
                continue
            name = f"{prefix}: {tpl['name']}" if prefix else tpl["name"]
            if AIProfile.objects.filter(
                    organization=provider.organization, name=name).exists():
                skipped += 1
                continue
            AIProfile.objects.create(
                organization=provider.organization,
                provider=provider,
                name=name,
                model_name=model_name,
                task_kind=tpl["task_kind"],
                system_prompt=tpl["system_prompt"],
                temperature=tpl["temperature"],
                max_tokens=tpl["max_tokens"],
                enabled=True,
            )
            created += 1
        if created:
            messages.success(request,
                f"Создано профилей: {created}. Пропущено (уже существуют): {skipped}.")
        else:
            messages.warning(request, "Ничего не создано (все уже существуют?)")
        return redirect("ai:profiles")

    providers = scoped(AIProvider, request).filter(enabled=True).order_by("name")
    return render(request, "ai/profiles_wizard.html", {
        "providers": providers,
        "templates": STANDARD_PROFILES,
    })


# ===== Привязки =====

@login_required
@require_perm("view_ai")
def bindings_list(request):
    qs = (scoped(AIProfileBinding, request)
          .select_related("profile", "profile__provider", "source")
          .order_by("-priority", "id"))
    f = {
        "scope":        request.GET.getlist("scope"),
        "task_kind":    request.GET.getlist("task_kind"),
        "organization": request.GET.getlist("organization"),
    }
    if f["scope"]:     qs = qs.filter(scope__in=f["scope"])
    if f["task_kind"]: qs = qs.filter(task_kind__in=f["task_kind"])
    if f["organization"]:
        qs = qs.filter(organization_id__in=f["organization"])

    page_obj = paginate(request, qs, per_page=50)
    bindings = list(page_obj.object_list)
    for b in bindings:
        b.usage_text, b.usage_url = _binding_usage(b)

    # Покрытие задач платформы — только если выбрана конкретная организация
    task_coverage = []
    if not request.all_orgs and request.organization:
        covered = {}
        for b in AIProfileBinding.objects.filter(
                organization=request.organization,
                scope=AIProfileBinding.Scope.PLATFORM_TASK,
                enabled=True).select_related("profile"):
            covered[b.task_kind] = b.profile.name
        for key, label in AIProfile.TaskKind.choices:
            if key == "generic" or key in UNUSED_TASKS:
                continue
            task_coverage.append({
                "task_kind": key,
                "label": label,
                "ok": key in covered,
                "profile": covered.get(key, ""),
                "usage": TASK_USAGE.get(key, ("", ""))[0],
            })

    return render(request, "ai/bindings.html", {
        "page_obj":      page_obj,
        "bindings":      bindings,
        "filters":       f,
        "scopes":        AIProfileBinding.Scope.choices,
        "task_kinds":    AIProfile.TaskKind.choices,
        "task_coverage": task_coverage,
    })


def _bindings_context(request):
    taken_tasks = set(
        AIProfileBinding.objects.filter(
            organization=request.organization,
            scope=AIProfileBinding.Scope.PLATFORM_TASK)
        .values_list("task_kind", flat=True))
    taken_sources = set(
        AIProfileBinding.objects.filter(
            organization=request.organization,
            scope=AIProfileBinding.Scope.SOURCE)
        .values_list("source_id", flat=True))
    has_org_default = AIProfileBinding.objects.filter(
        organization=request.organization,
        scope=AIProfileBinding.Scope.ORGANIZATION_DEFAULT).exists()

    task_options = [(k, l) for k, l in AIProfile.TaskKind.choices
                    if k != "generic" and k not in taken_tasks]
    source_options = [(s.pk, s.name) for s in
                      scoped(Source, request).order_by("name")
                      if s.pk not in taken_sources]

    return {
        "profiles": scoped(AIProfile, request).filter(enabled=True).order_by("name"),
        "sources":  scoped(Source, request).order_by("name"),
        "scopes":   AIProfileBinding.Scope.choices,
        "task_kinds": AIProfile.TaskKind.choices,
        "task_options":   task_options,
        "source_options": source_options,
        "has_org_default": has_org_default,
    }


@login_required
@require_perm("manage_ai")
def binding_create(request):
    if request.method == "POST":
        profile = get_object_or_404(
            scoped(AIProfile, request), pk=request.POST["profile"])
        scope = request.POST["scope"]
        task_kind = ""
        source_id = None

        if scope == AIProfileBinding.Scope.PLATFORM_TASK:
            task_kind = request.POST.get("task_kind") or ""
            if not task_kind:
                messages.error(request, "Выберите задачу")
                return redirect("ai:binding_create")
            if AIProfileBinding.objects.filter(
                    organization=profile.organization,
                    scope=scope, task_kind=task_kind).exists():
                messages.error(request,
                    f"Для задачи «{dict(AIProfile.TaskKind.choices)[task_kind]}» "
                    "уже есть привязка")
                return redirect("ai:binding_create")

        elif scope == AIProfileBinding.Scope.SOURCE:
            source_id = request.POST.get("source")
            if not source_id:
                messages.error(request, "Выберите источник")
                return redirect("ai:binding_create")
            if AIProfileBinding.objects.filter(
                    organization=profile.organization,
                    scope=scope, source_id=source_id).exists():
                messages.error(request, "Для этого источника уже есть привязка")
                return redirect("ai:binding_create")

        elif scope == AIProfileBinding.Scope.ORGANIZATION_DEFAULT:
            if AIProfileBinding.objects.filter(
                    organization=profile.organization, scope=scope).exists():
                messages.error(request, "Дефолт организации уже задан")
                return redirect("ai:binding_create")

        AIProfileBinding.objects.create(
            organization=profile.organization,
            profile=profile,
            scope=scope,
            task_kind=task_kind,
            source_id=source_id or None,
            priority=int(request.POST.get("priority") or 10),
            enabled=request.POST.get("enabled") == "on",
        )
        messages.success(request, "Привязка создана")
        return redirect("ai:bindings")

    preselect_source = request.GET.get("source", "")
    preselect_task   = request.GET.get("task", "")
    return render(request, "ai/binding_form.html", {
        "binding": None,
        "preselect_source": preselect_source,
        "preselect_task":   preselect_task,
        **_bindings_context(request),
    })


@login_required
@require_perm("manage_ai")
@require_POST
def binding_toggle(request, pk):
    b = get_object_or_404(scoped(AIProfileBinding, request), pk=pk)
    b.enabled = not b.enabled
    b.save(update_fields=["enabled"])
    return redirect("ai:bindings")


@login_required
@require_perm("manage_ai")
@require_POST
def binding_delete(request, pk):
    b = get_object_or_404(scoped(AIProfileBinding, request), pk=pk)
    b.delete()
    messages.success(request, "Привязка удалена")
    return redirect("ai:bindings")


@login_required
@require_perm("view_ai")
def ai_job_status(request, pk):
    """Состояние задания для блока «Анализ ИИ» (опрос без перезагрузки)."""
    from django.http import JsonResponse
    from .panel import job_dict
    job = get_object_or_404(scoped(AIJob, request).select_related("profile"), pk=pk)
    return JsonResponse(job_dict(job))


# Где в интерфейсе запускается задача (подсказки на вкладке «Привязки»)
TASK_USAGE = {
    "summarize_incident": ("Карточка инцидента → «Сводка инцидента»", "/incidents/"),
    "triage_suggest": ("Карточки оповещения и инцидента → «План реагирования»", "/alerts/"),
    "classify_alert": ("Карточка оповещения → «Классифицировать оповещение»", "/alerts/"),
    "enrich_event": ("Карточка события → «Объяснить событие»", "/events/"),
    "classify_event": ("Резерв для автоматической обработки потока, в версии 1.1 не вызывается. Привязка ни на что не влияет", ""),
    "score_anomaly": ("Резерв для автоматической обработки потока, в версии 1.1 не вызывается. Привязка ни на что не влияет", ""),
    "generic": ("Не используется", ""),
}


def _binding_usage(b):
    if b.scope == "source":
        return ("Карточка события этого источника → «Объяснить событие»",
                f"/events/?source_id={b.source_id}")
    if b.scope == "organization_default":
        return ("Все кнопки ИИ, у задачи которых нет своей привязки", "")
    return TASK_USAGE.get(b.task_kind, ("", ""))
