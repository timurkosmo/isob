# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Базы сигнатур и общая библиотека правил.

Загрузка базы пишет правила в общую библиотеку платформы (SignatureRule),
выполняет её сервис signatures. Организация добавляет нужные правила из
библиотеки к себе: создаётся Rule со ссылкой library_rule.
"""
from datetime import timedelta

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db import transaction
from django.db.models import Count, OuterRef, Q, Subquery
from django.shortcuts import render, redirect, get_object_or_404
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from apps.rules.models import Rule, RuleVersion
from apps.tenancy.permissions import require_perm
from siem_core.pagination import paginate

from .loaders import get_loader
from .models import SignatureFeed, SignatureImport, SignatureRule

S = SignatureImport.Status
ACTIVE = (S.QUEUED, S.RUN)
STALE_AFTER = timedelta(minutes=10)   # выполняется без прогресса - сервис аварийно завершился


def _mark_stale(qs=None):
    qs = SignatureImport.objects.all() if qs is None else qs
    qs.filter(status=S.RUN, updated_at__lt=timezone.now() - STALE_AFTER).update(
        status=S.FAIL, finished_at=timezone.now(), updated_at=timezone.now(),
        error="Загрузка прервана: нет прогресса больше 10 минут. Запустите загрузку повторно.")


# ---------- базы сигнатур ----------

@login_required
@require_perm("manage_rules")
def feeds_list(request):
    _mark_stale()
    feeds = SignatureFeed.objects.annotate(lib_count=Count("rules")).order_by("name")
    imports = SignatureImport.objects.all()
    stats_by_feed = {f.id: imports.filter(feed=f, status=S.DONE).order_by("-finished_at").first()
                     for f in feeds}
    running = dict(imports.filter(status__in=ACTIVE).values_list("feed_id", "pk"))
    in_org = {}
    if request.organization:
        in_org = dict(Rule.objects.filter(organization=request.organization,
                                          library_rule__isnull=False)
                      .values("library_rule__feed_id").annotate(n=Count("id"))
                      .values_list("library_rule__feed_id", "n"))
    return render(request, "signatures/feeds.html", {
        "feeds": feeds,
        "recent_imports": imports.select_related("feed", "author").order_by("-started_at", "-id")[:30],
        "stats_by_feed": stats_by_feed,
        "running": running,
        "in_org": in_org,
    })


@login_required
@require_perm("manage_rules")
@require_POST
def feed_import(request, pk):
    feed = get_object_or_404(SignatureFeed, pk=pk, enabled=True)
    if not request.user.is_platform_staff:
        messages.error(request, "Библиотеку правил обновляет сотрудник платформы")
        return redirect("signatures:feeds")
    if not get_loader(feed.kind):
        messages.error(request, f"Загрузчик для {feed.kind} не найден")
        return redirect("signatures:feeds")

    current = SignatureImport.objects.filter(feed=feed)
    _mark_stale(current)
    active = current.filter(status__in=ACTIVE).order_by("-id").first()
    if active:
        messages.info(request, "Загрузка этой базы уже поставлена или выполняется")
        return redirect("signatures:import_detail", pk=active.pk)

    imp = SignatureImport.objects.create(feed=feed, status=S.QUEUED, author=request.user)
    messages.success(request, f"Загрузка «{feed.name}» в библиотеку поставлена в очередь. "
                              "Страницу можно закрыть.")
    return redirect("signatures:import_detail", pk=imp.pk)


@login_required
@require_perm("manage_rules")
def import_detail(request, pk):
    _mark_stale(SignatureImport.objects.filter(pk=pk))
    imp = get_object_or_404(SignatureImport.objects.select_related("feed", "author"), pk=pk)
    busy = (SignatureImport.objects.filter(status=S.RUN).exclude(pk=imp.pk)
            .select_related("feed").order_by("-id").first())
    waiting = (imp.status == S.QUEUED and busy is None
               and timezone.now() - imp.created_at > timedelta(seconds=30))
    return render(request, "signatures/import_detail.html",
                  {"imp": imp, "queue_stuck": waiting,
                   "queue_busy": busy if imp.status == S.QUEUED else None})


@login_required
@require_perm("manage_rules")
def imports_list(request):
    _mark_stale()
    qs = SignatureImport.objects.select_related("feed", "author").order_by("-started_at", "-id")
    f = {"feed": request.GET.getlist("feed"), "status": request.GET.getlist("status")}
    if f["feed"]:   qs = qs.filter(feed_id__in=f["feed"])
    if f["status"]: qs = qs.filter(status__in=f["status"])
    page_obj = paginate(request, qs, per_page=50)
    return render(request, "signatures/imports.html", {
        "page_obj": page_obj,
        "imports":  page_obj.object_list,
        "filters":  f,
        "feed_options":   [(str(fd.id), fd.name) for fd in SignatureFeed.objects.order_by("name")],
        "status_options": S.choices,
    })


# ---------- библиотека правил ----------

def _library_filtered(request):
    qs = SignatureRule.objects.select_related("feed")
    g = request.GET
    f = {"q": g.get("q", "").strip(), "feed": g.getlist("feed"), "severity": g.getlist("severity"),
         "added": g.get("added", ""), "import": g.get("import", "")}
    if f["q"]:
        qs = qs.filter(Q(name__icontains=f["q"]) | Q(slug__icontains=f["q"]))
    if f["feed"]:
        qs = qs.filter(feed_id__in=f["feed"])
    if f["severity"]:
        qs = qs.filter(severity__in=f["severity"])
    if f["import"].isdigit():
        qs = qs.filter(last_import_id=int(f["import"]))
    if request.organization:
        qs = qs.annotate(org_rule_id=Subquery(
            Rule.objects.filter(organization=request.organization, library_rule=OuterRef("pk"))
            .values("id")[:1]))
        if f["added"] == "yes":
            qs = qs.filter(org_rule_id__isnull=False)
        elif f["added"] == "no":
            qs = qs.filter(org_rule_id__isnull=True)
    return qs.order_by("name", "id"), f


@login_required
@require_perm("manage_rules")
def library_list(request):
    qs, f = _library_filtered(request)
    page_obj = paginate(request, qs, per_page=50)
    imp = (SignatureImport.objects.select_related("feed").filter(pk=f["import"]).first()
           if f["import"].isdigit() else None)
    return render(request, "signatures/library.html", {
        "page_obj": page_obj,
        "rules": page_obj.object_list,
        "filters": f,
        "imp": imp,
        "feed_options": [(str(fd.id), fd.name) for fd in SignatureFeed.objects.order_by("name")],
        "severities": Rule.Severity.choices,
        "states": [(k, l) for k, l in Rule.State.choices if k != Rule.State.DISABLED],
    })


@login_required
@require_perm("manage_rules")
@require_POST
def library_add(request):
    back = reverse("signatures:library") + (f"?{request.GET.urlencode()}" if request.GET else "")
    org = request.organization
    if not org:
        messages.error(request, "Выберите в шапке одну организацию: правила добавляются в неё")
        return redirect(back)
    state = request.POST.get("state", Rule.State.TESTING)
    if state not in dict(Rule.State.choices):
        state = Rule.State.TESTING

    qs, _ = _library_filtered(request)
    if request.POST.get("mode") != "all":
        ids = [int(x) for x in request.POST.getlist("rule_ids") if x.isdigit()]
        qs = qs.filter(id__in=ids)
    libs = list(qs[:5000])

    taken = dict(Rule.objects.filter(organization=org, library_rule__isnull=True,
                                     slug__in=[lr.slug for lr in libs]).values_list("slug", "id"))
    added = linked = skipped = 0
    with transaction.atomic():
        for lr in libs:
            if getattr(lr, "org_rule_id", None):
                skipped += 1
                continue
            if lr.slug in taken:
                Rule.objects.filter(pk=taken[lr.slug]).update(library_rule=lr)
                linked += 1
                continue
            r = Rule.objects.create(
                organization=org, slug=lr.slug, name=lr.name, description=lr.description,
                kind=lr.kind, severity=lr.severity, state=state,
                attack_techniques=lr.attack_techniques, owasp=lr.owasp,
                sigma_yaml=lr.sigma_yaml, library_rule=lr)
            RuleVersion.objects.create(rule=r, version=1, sigma_yaml=lr.sigma_yaml, author=request.user)
            added += 1

    messages.success(request,
        f"Добавлено в «{org.name}»: {added} в состоянии «{dict(Rule.State.choices)[state]}». "
        f"Связано с уже существующими: {linked}. Уже были в организации: {skipped}. "
        "Коррелятор проверит правила в течение минуты, смотрите фильтр «Исполнение» в правилах.")
    return redirect(back)
