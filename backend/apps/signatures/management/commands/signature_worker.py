# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Сервис signatures: выполняет загрузки баз сигнатур из очереди.

Веб-интерфейс создаёт SignatureImport со статусом queued. Сервис забирает
задание атомарно и выполняет его вне gunicorn, поэтому перезапуск web
на загрузку не влияет. Рассчитан на один экземпляр.
"""
import logging
import time

from django.core.management.base import BaseCommand
from django.db import close_old_connections, transaction
from django.utils import timezone

from apps.signatures.models import SignatureImport
from apps.signatures.runner import run_import

log = logging.getLogger("signatures")
S = SignatureImport.Status


def pick():
    with transaction.atomic():
        imp = (SignatureImport.objects.select_for_update(skip_locked=True)
               .filter(status=S.QUEUED).order_by("id").first())
        if imp is None:
            return None
        SignatureImport.objects.filter(pk=imp.pk).update(status=S.RUN, updated_at=timezone.now())
        return imp.pk


class Command(BaseCommand):
    help = "Загрузка баз сигнатур из очереди"

    def handle(self, *args, **options):
        import os, socket
        if os.environ.get("SIGNATURES_FORCE_IPV4") == "1":
            orig = socket.getaddrinfo
            socket.getaddrinfo = lambda host, port, family=0, *a, **k: orig(host, port, socket.AF_INET, *a, **k)
            log.info("signature_worker: подключение только по IPv4")
        n = SignatureImport.objects.filter(status=S.RUN).update(
            status=S.FAIL, finished_at=timezone.now(), updated_at=timezone.now(),
            error="Загрузка прервана: сервис signatures был перезапущен. Запустите загрузку повторно.")
        log.info("signature_worker запущен, прервано незавершённых импортов: %d", n)
        while True:
            close_old_connections()
            try:
                imp_id = pick()
            except Exception:
                log.exception("ошибка выбора задания")
                time.sleep(5)
                continue
            if imp_id is None:
                time.sleep(2)
                continue
            run_import(imp_id)
