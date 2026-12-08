# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect, get_object_or_404
from django.views.decorators.http import require_POST
from django.utils.text import slugify

from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped, resolve_target_org
from siem_core.pagination import paginate
from .models import Rule, RuleVersion
from .presets import PRESETS, get_preset, build_yaml


def _parse_list(s):
    return [x.strip() for x in s.split(",") if x.strip()]


def _yaml_error(text):
    """Текст ошибки, если правило не разбирается, иначе пустая строка."""
    if not text.strip():
        return ""
    import yaml
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as ex:
        return "Ошибка YAML: " + " ".join(str(ex).split())[:300]
    if not isinstance(data, dict) or not isinstance(data.get("detection"), dict):
        return "В правиле нет блока detection"
    return ""


def _rules_filtered(request):
    """Общий фильтр списка и выгрузки. Источник правила определяем по префиксу slug."""
    from django.db.models import Q
    qs = scoped(Rule, request).select_related("organization")
    f = {
        "q":            request.GET.get("q", ""),
        "severity":     request.GET.getlist("severity"),
        "state":        request.GET.getlist("state"),
        "kind":         request.GET.getlist("kind"),
        "source":       request.GET.getlist("source"),
        "exec":         request.GET.getlist("exec"),
        "organization": request.GET.getlist("organization"),
    }
    if f["q"]:        qs = qs.filter(name__icontains=f["q"])
    if f["severity"]: qs = qs.filter(severity__in=f["severity"])
    if f["state"]:    qs = qs.filter(state__in=f["state"])
    if f["kind"]:     qs = qs.filter(kind__in=f["kind"])
    if f["source"]:
        src = {"manual": ~Q(slug__startswith="sigma-") & ~Q(slug__startswith="modsec-"),
               "sigma":  Q(slug__startswith="sigma-"),
               "modsec": Q(slug__startswith="modsec-")}
        cond = Q(pk__in=[])
        for s in f["source"]:
            if s in src:
                cond |= src[s]
        qs = qs.filter(cond)
    if f["exec"]:
        m = {"error": "error", "ok": "ok", "unchecked": ""}
        qs = qs.filter(exec_status__in=[m[x] for x in f["exec"] if x in m])
    if f["organization"]:
        qs = qs.filter(organization_id__in=f["organization"])
    return qs, f


SOURCE_OPTIONS = [("manual", "Созданные вручную"),
                  ("sigma",  "Импорт SigmaHQ"),
                  ("modsec", "Импорт ModSecurity CRS")]


@login_required
def rule_list(request):
    qs, f = _rules_filtered(request)
    page_obj = paginate(request, qs.order_by("name", "id"), per_page=50)
    return render(request, "rules/list.html", {
        "page_obj":       page_obj,
        "rules":          page_obj.object_list,
        "filters":        f,
        "severities":     Rule.Severity.choices,
        "states":         Rule.State.choices,
        "kinds":          Rule.Kind.choices,
        "source_options": SOURCE_OPTIONS,
        "exec_options":   [("error", "Не исполняются"), ("ok", "Исполняются"),
                           ("unchecked", "Не проверены")],
    })


@login_required
def rule_detail(request, pk):
    r = get_object_or_404(scoped(Rule, request), pk=pk)
    return render(request, "rules/detail.html",
                  {"rule": r, "versions": r.versions.order_by("-version")[:10]})


@login_required
@require_perm("manage_rules")
def rule_create(request):
    """Выбор режима: мастер (пресеты) или расширенный (YAML)."""
    return render(request, "rules/create_choose.html", {
        "presets": PRESETS,
    })


@login_required
@require_perm("manage_rules")
def rule_wizard(request, preset_id):
    """Мастер создания правила из пресета."""
    preset = get_preset(preset_id)
    if not preset:
        messages.error(request, "Шаблон не найден")
        return redirect("rules:create")

    if request.method == "POST":
        target_org = resolve_target_org(request)
        if not target_org:
            messages.error(request, "Выберите организацию")
            return redirect("rules:wizard", preset_id=preset_id)

        name = request.POST.get("name", "").strip() or preset["name"]
        slug = request.POST.get("slug", "").strip() or slugify(name)
        state = request.POST.get("state", Rule.State.ENABLED)

        # Собираем параметры
        params = {}
        for p in preset["params"]:
            raw = request.POST.get(f"param_{p['key']}", "")
            if p["type"] == "int":
                try:
                    params[p["key"]] = int(raw)
                except (ValueError, TypeError):
                    params[p["key"]] = p["default"]
            else:
                params[p["key"]] = raw or p["default"]

        yaml_text = build_yaml(preset, params, name)

        if Rule.objects.filter(organization=target_org, slug=slug).exists():
            messages.error(request, f"Правило со slug «{slug}» уже существует")
        else:
            r = Rule.objects.create(
                organization=target_org,
                slug=slug, name=name,
                description=preset.get("description", ""),
                kind=preset["kind"],
                severity=preset["severity"],
                state=state,
                attack_techniques=preset.get("attack", []),
                owasp=preset.get("owasp", []),
                sigma_yaml=yaml_text,
            )
            RuleVersion.objects.create(
                rule=r, version=1, sigma_yaml=yaml_text, author=request.user)
            messages.success(request,
                f"Правило «{name}» создано со статусом «{r.get_state_display()}»")
            return redirect("rules:detail", pk=r.pk)

    return render(request, "rules/wizard.html", {
        "preset": preset,
        "states": Rule.State.choices,
    })


@login_required
@require_perm("manage_rules")
def rule_create_advanced(request):
    """Создание через ручной YAML."""
    if request.method == "POST":
        target_org = resolve_target_org(request)
        if not target_org:
            messages.error(request, "Выберите организацию")
            return redirect("rules:create_advanced")
        name = request.POST["name"]
        slug = request.POST.get("slug") or slugify(name)
        err = _yaml_error(request.POST.get("sigma_yaml", ""))
        if err:
            messages.error(request, err)
            return _render_form(request, Rule(
                name=name, slug=request.POST.get("slug", ""),
                description=request.POST.get("description", ""),
                kind=request.POST.get("kind", Rule.Kind.SIMPLE),
                severity=request.POST.get("severity", Rule.Severity.MEDIUM),
                state=request.POST.get("state", Rule.State.DRAFT),
                attack_techniques=_parse_list(request.POST.get("attack_techniques", "")),
                owasp=_parse_list(request.POST.get("owasp", "")),
                sigma_yaml=request.POST.get("sigma_yaml", "")))
        r = Rule.objects.create(
            organization=target_org,
            slug=slug, name=name,
            description=request.POST.get("description", ""),
            kind=request.POST.get("kind", Rule.Kind.SIMPLE),
            severity=request.POST.get("severity", Rule.Severity.MEDIUM),
            state=request.POST.get("state", Rule.State.DRAFT),
            attack_techniques=_parse_list(request.POST.get("attack_techniques", "")),
            owasp=_parse_list(request.POST.get("owasp", "")),
            sigma_yaml=request.POST.get("sigma_yaml", ""),
        )
        RuleVersion.objects.create(
            rule=r, version=1, sigma_yaml=r.sigma_yaml, author=request.user)
        messages.success(request, "Правило создано")
        return redirect("rules:detail", pk=r.pk)
    return _render_form(request, None)


@login_required
@require_perm("manage_rules")
def rule_edit(request, pk):
    r = get_object_or_404(scoped(Rule, request), pk=pk)
    if request.method == "POST":
        new_yaml = request.POST.get("sigma_yaml", "")
        changed = new_yaml != r.sigma_yaml
        r.name = request.POST["name"]
        r.description = request.POST.get("description", "")
        r.kind = request.POST.get("kind", r.kind)
        r.severity = request.POST.get("severity", r.severity)
        r.state = request.POST.get("state", r.state)
        r.attack_techniques = _parse_list(request.POST.get("attack_techniques", ""))
        r.owasp = _parse_list(request.POST.get("owasp", ""))
        r.sigma_yaml = new_yaml
        err = _yaml_error(new_yaml)
        if err:
            messages.error(request, err)
            return _render_form(request, r)      # изменения не сохраняются
        if changed:
            if r.library_rule_id:
                r.library_rule = None
                messages.info(request, "Текст изменён вручную: правило больше не обновляется "
                                       "из библиотеки правил")
            r.exec_status = ""
            r.version += 1
            RuleVersion.objects.create(
                rule=r, version=r.version, sigma_yaml=new_yaml, author=request.user)
        r.save()
        messages.success(request, "Сохранено")
        return redirect("rules:detail", pk=r.pk)
    return _render_form(request, r)


def _render_form(request, rule):
    return render(request, "rules/form.html", {
        "rule": rule,
        "severities": Rule.Severity.choices,
        "states":     Rule.State.choices,
        "kinds":      Rule.Kind.choices,
        "source_options": [("manual","Созданные вручную"),
                            ("sigma","Импорт SigmaHQ"),
                            ("modsec","Импорт ModSecurity CRS")],
    })


@login_required
@require_perm("manage_rules")
@require_POST
def rule_toggle(request, pk):
    r = get_object_or_404(scoped(Rule, request), pk=pk)
    r.state = Rule.State.DISABLED if r.state == Rule.State.ENABLED else Rule.State.ENABLED
    r.save(update_fields=["state"])
    messages.success(request, f"Правило переведено в состояние: {r.get_state_display()}")
    return redirect("rules:detail", pk=pk)


@login_required
@require_perm("manage_rules")
@require_POST
def rule_delete(request, pk):
    r = get_object_or_404(scoped(Rule, request), pk=pk)
    r.delete()
    messages.success(request, "Правило удалено")
    return redirect("rules:list")



@login_required
@require_perm("manage_rules")
@require_POST
def rule_bulk_action(request):
    """Массовое действие над выбранными правилами."""
    ids = request.POST.getlist("rule_ids")
    action = request.POST.get("bulk_action", "")
    if not ids or not action:
        messages.error(request, "Не выбраны правила или действие")
        return redirect("rules:list")

    qs = scoped(Rule, request).filter(id__in=ids)
    count = qs.count()

    if action == "enable":
        qs.update(state=Rule.State.ENABLED)
        messages.success(request, f"Включено правил: {count}")
    elif action == "disable":
        qs.update(state=Rule.State.DISABLED)
        messages.success(request, f"Выключено правил: {count}")
    elif action == "testing":
        qs.update(state=Rule.State.TESTING)
        messages.success(request, f"Переведено в тест: {count}")
    elif action == "delete":
        qs.delete()
        messages.success(request, f"Удалено правил: {count}")
    else:
        messages.error(request, "Неизвестное действие")

    return redirect("rules:list")



from django.http import HttpResponse


@login_required
def rule_export_yaml(request, pk):
    r = get_object_or_404(scoped(Rule, request), pk=pk)
    content = r.sigma_yaml or ""
    response = HttpResponse(content, content_type="application/x-yaml; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{r.slug}.yml"'
    return response



from siem_core.exports import dispatch_export


@login_required
def rules_export_list(request):
    qs, _ = _rules_filtered(request)
    qs = qs.order_by("name", "id")[:50000]
    headers = ["slug", "Название", "Тип", "Критичность", "Состояние",
               "ATT&CK", "OWASP", "Версия", "Организация"]

    def rows():
        for r in qs.iterator():
            yield [
                r.slug, r.name, r.get_kind_display(),
                r.get_severity_display(), r.get_state_display(),
                ", ".join(r.attack_techniques or []),
                ", ".join(r.owasp or []),
                r.version, r.organization.name,
            ]

    return dispatch_export(request, "rules", "Правила", headers, rows())
