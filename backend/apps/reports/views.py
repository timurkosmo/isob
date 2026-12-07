# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from datetime import datetime
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.files.base import ContentFile
from django.http import FileResponse, Http404
from django.shortcuts import render, redirect, get_object_or_404
from django.utils import timezone
from django.views.decorators.http import require_POST

from apps.tenancy.permissions import require_perm
from apps.tenancy.scoping import scoped
from .models import Report
from .generators import generate


def _parse_dt(s):
    if not s:
        return None
    try:
        return timezone.make_aware(datetime.fromisoformat(s))
    except (ValueError, TypeError):
        return None


@login_required
def report_list(request):
    from siem_core.pagination import paginate
    qs = (scoped(Report, request)
          .select_related("author", "organization")
          .order_by("-created_at", "-id"))
    f = {
        "template":     request.GET.getlist("template"),
        "status":       request.GET.getlist("status"),
        "organization": request.GET.getlist("organization"),
    }
    if f["template"]: qs = qs.filter(template__in=f["template"])
    if f["status"]:   qs = qs.filter(status__in=f["status"])
    if f["organization"]:
        qs = qs.filter(organization_id__in=f["organization"])
    page_obj = paginate(request, qs, per_page=50)
    return render(request, "reports/list.html", {
        "page_obj":  page_obj,
        "reports":   page_obj.object_list,
        "filters":   f,
        "templates": Report.Template.choices,
        "statuses":  Report.Status.choices,
    })


@login_required
@require_perm("export")
def report_create(request):
    from apps.tenancy.scoping import resolve_target_org
    if request.method == "POST":
        target_org = resolve_target_org(request)
        if not target_org:
            messages.error(request, "Выберите организацию")
            return redirect("reports:create")
        tpl = request.POST.get("template")
        if tpl not in dict(Report.Template.choices):
            messages.error(request, "Неизвестный шаблон")
            return redirect("reports:create")
        r = Report.objects.create(
            organization=target_org,
            template=tpl,
            params={},
            period_from=_parse_dt(request.POST.get("period_from")),
            period_to  =_parse_dt(request.POST.get("period_to")),
            status=Report.Status.RUN,
            author=request.user)
        try:
            filename, data = generate(r)
            r.file.save(filename, ContentFile(data), save=False)
            r.status = Report.Status.DONE
            r.finished_at = timezone.now()
            r.save()
            messages.success(request, "Отчёт готов")
        except Exception as ex:
            r.status = Report.Status.FAIL
            r.error = str(ex)[:1000]
            r.finished_at = timezone.now()
            r.save()
            messages.error(request, f"Не удалось сформировать: {ex}")
        return redirect("reports:detail", pk=r.pk)
    return render(request, "reports/form.html",
                  {"templates": Report.Template.choices})


@login_required
def report_detail(request, pk):
    r = get_object_or_404(scoped(Report, request), pk=pk)
    return render(request, "reports/detail.html", {"report": r})


@login_required
def report_download(request, pk):
    r = get_object_or_404(scoped(Report, request), pk=pk)
    if not r.file:
        raise Http404("Файл не создан")
    return FileResponse(r.file.open("rb"), as_attachment=True,
                        filename=r.file.name.split("/")[-1])


@login_required
@require_perm("export")
@require_POST
def report_delete(request, pk):
    r = get_object_or_404(scoped(Report, request), pk=pk)
    if r.file:
        r.file.delete(save=False)
    r.delete()
    messages.success(request, "Отчёт удалён")
    return redirect("reports:list")
