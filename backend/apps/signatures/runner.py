# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Выполнение импорта базы сигнатур в общую библиотеку. Вызывается сервисом signatures.

После загрузки правила организаций, добавленные из библиотеки, получают новый текст.
Состояние правила (включено, тестирование) не меняется.
"""
import logging
import time

from django.db.models import Q
from django.utils import timezone

from apps.rules.models import Rule, RuleVersion

from .loaders import get_loader
from .models import SignatureImport, SignatureRule

log = logging.getLogger("signatures")


def save_stats(imp_id, stats, t0, **extra):
    SignatureImport.objects.filter(pk=imp_id).update(
        rules_added=stats.added, rules_updated=stats.updated,
        rules_skipped=stats.skipped, rules_total=stats.total,
        log=stats.as_log(), duration_ms=int((time.monotonic() - t0) * 1000),
        updated_at=timezone.now(), **extra)


def propagate(imp):
    """Связать ранее импортированные правила организаций с библиотекой по slug
    и обновить текст у копий правил, затронутых этим импортом."""
    by_slug = dict(SignatureRule.objects.values_list("slug", "id"))
    linked = 0
    for r in (Rule.objects.filter(library_rule__isnull=True)
              .filter(Q(slug__startswith="sigma-") | Q(slug__startswith="modsec-"))
              .only("id", "slug")):
        if r.slug in by_slug:
            Rule.objects.filter(pk=r.pk).update(library_rule_id=by_slug[r.slug])
            linked += 1

    updated = 0
    for lr in SignatureRule.objects.filter(last_import=imp):
        for r in Rule.objects.filter(library_rule=lr).exclude(sigma_yaml=lr.sigma_yaml):
            r.name, r.description, r.kind, r.severity = lr.name, lr.description, lr.kind, lr.severity
            r.attack_techniques, r.owasp, r.sigma_yaml = lr.attack_techniques, lr.owasp, lr.sigma_yaml
            r.version += 1
            r.exec_status = ""
            r.save()
            RuleVersion.objects.create(rule=r, version=r.version, sigma_yaml=lr.sigma_yaml,
                                       author=imp.author)
            updated += 1
    return linked, updated


def run_import(imp_id):
    t0 = time.monotonic()
    loader = None
    try:
        imp = SignatureImport.objects.select_related("author", "feed").get(pk=imp_id)
        log.info("импорт %s: %s", imp_id, imp.feed.kind)
        Loader = get_loader(imp.feed.kind)
        if Loader is None:
            raise RuntimeError(f"Загрузчик для {imp.feed.kind} не найден")
        loader = Loader(user=imp.author, feed=imp.feed, imp_id=imp.id)
        loader.on_progress = lambda stats: save_stats(imp_id, stats, t0)
        loader.run()
        linked, updated = propagate(imp)
        loader.stats.log_line(f"Правил организаций связано с библиотекой: {linked}, "
                              f"обновлено в организациях: {updated}")
        save_stats(imp_id, loader.stats, t0,
                   status=SignatureImport.Status.DONE, finished_at=timezone.now())
        log.info("импорт %s завершён: +%d ↻%d, в организациях обновлено %d",
                 imp_id, loader.stats.added, loader.stats.updated, updated)
    except Exception as ex:
        log.exception("импорт %s: ошибка", imp_id)
        fields = dict(status=SignatureImport.Status.FAIL, error=str(ex)[:2000],
                      finished_at=timezone.now())
        if loader is not None:
            save_stats(imp_id, loader.stats, t0, **fields)
        else:
            SignatureImport.objects.filter(pk=imp_id).update(updated_at=timezone.now(), **fields)
