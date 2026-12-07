# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

import time

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_POST

from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped
from siem_core.pagination import paginate

from .models import SignatureFeed, SignatureImport
from .loaders import get_loader


@login_required
@require_perm("manage_rules")
def feeds_list(request):
    feeds = SignatureFeed.objects.all().order_by("name")

    recent_imports = (scoped(SignatureImport, request)
                       .select_related("feed", "author")
                       .order_by("-started_at", "-id")[:30])

    stats_by_feed = {}
    for feed in feeds:
        last = (scoped(SignatureImport, request)
                 .filter(feed=feed, status="done")
                 .order_by("-finished_at").first())
        stats_by_feed[feed.id] = last

    return render(request, "signatures/feeds.html", {
        "feeds": feeds,
        "recent_imports": recent_imports,
        "stats_by_feed": stats_by_feed,
    })


@login_required
@require_perm("manage_rules")
@require_POST
def feed_import(request, pk):
    feed = get_object_or_404(SignatureFeed, pk=pk, enabled=True)

    if not request.organization:
        messages.error(request, "Выберите организацию")
        return redirect("signatures:feeds")

    imp = SignatureImport.objects.create(
        organization=request.organization,
        feed=feed,
        status=SignatureImport.Status.RUN,
        author=request.user,
    )

    Loader = get_loader(feed.kind)
    if not Loader:
        imp.status = SignatureImport.Status.FAIL
        imp.error = f"Загрузчик для {feed.kind} не найден"
        imp.finished_at = timezone.now()
        imp.save()
        messages.error(request, imp.error)
        return redirect("signatures:feeds")

    t0 = time.monotonic()
    try:
        loader = Loader(organization=request.organization, user=request.user)
        loader.run()
        imp.rules_added    = loader.stats.added
        imp.rules_updated  = loader.stats.updated
        imp.rules_skipped  = loader.stats.skipped
        imp.rules_total    = loader.stats.total
        imp.log            = loader.stats.as_log()
        imp.status         = SignatureImport.Status.DONE
        messages.success(request,
            f"{feed.name}: добавлено {loader.stats.added}, "
            f"обновлено {loader.stats.updated}, "
            f"пропущено {loader.stats.skipped} из {loader.stats.total}")
    except Exception as ex:
        imp.status = SignatureImport.Status.FAIL
        imp.error = str(ex)[:2000]
        messages.error(request, f"Ошибка импорта: {ex}")
    finally:
        imp.finished_at = timezone.now()
        imp.duration_ms = int((time.monotonic() - t0) * 1000)
        imp.save()

    return redirect("signatures:import_detail", pk=imp.pk)


@login_required
@require_perm("manage_rules")
def import_detail(request, pk):
    imp = get_object_or_404(scoped(SignatureImport, request)
                             .select_related("feed", "author"), pk=pk)
    return render(request, "signatures/import_detail.html", {"imp": imp})


@login_required
@require_perm("manage_rules")
def imports_list(request):
    qs = (scoped(SignatureImport, request)
          .select_related("feed", "author", "organization")
          .order_by("-started_at", "-id"))

    f = {
        "feed":   request.GET.getlist("feed"),
        "status": request.GET.getlist("status"),
    }
    if f["feed"]:   qs = qs.filter(feed_id__in=f["feed"])
    if f["status"]: qs = qs.filter(status__in=f["status"])

    page_obj = paginate(request, qs, per_page=50)

    feed_options = [(str(fd.id), fd.name)
                    for fd in SignatureFeed.objects.order_by("name")]

    return render(request, "signatures/imports.html", {
        "page_obj": page_obj,
        "imports":  page_obj.object_list,
        "filters":  f,
        "feed_options":   feed_options,
        "status_options": SignatureImport.Status.choices,
    })
