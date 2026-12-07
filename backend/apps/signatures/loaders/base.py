# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Базовый класс загрузчика правил из открытого источника.

Логика общая: скачиваем архив репозитория как zip (без git),
проходим по файлам, конвертируем каждый в Sigma YAML и Rule.
"""
import io
import logging
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib import request as urlreq

from django.utils import timezone
from django.utils.text import slugify

from apps.rules.models import Rule, RuleVersion


log = logging.getLogger("signatures.loader")


@dataclass
class LoadStats:
    added: int = 0
    updated: int = 0
    skipped: int = 0
    total: int = 0
    lines: list = field(default_factory=list)

    def log_line(self, text):
        self.lines.append(text)

    def as_log(self):
        return "\n".join(self.lines[-500:])


class BaseLoader:
    """Базовый загрузчик. Наследники переопределяют download() и iter_rules()."""

    archive_url = ""
    archive_subdir = ""  # Какую папку внутри архива обрабатывать
    author_tag = "imported"

    def __init__(self, organization, user=None):
        self.organization = organization
        self.user = user
        self.stats = LoadStats()

    def run(self):
        """Главный метод. Возвращает LoadStats."""
        t0 = time.monotonic()
        self.stats.log_line(f"[{timezone.now():%H:%M:%S}] Начало импорта "
                             f"из {self.__class__.__name__}")
        try:
            archive_bytes = self.download()
            self.stats.log_line(
                f"[{timezone.now():%H:%M:%S}] Скачан архив, "
                f"{len(archive_bytes) // 1024} КБ")
            self.process_archive(archive_bytes)
        except Exception as ex:
            log.exception("loader failed")
            self.stats.log_line(f"[ERROR] {ex}")
            raise
        finally:
            dt = int((time.monotonic() - t0) * 1000)
            self.stats.log_line(
                f"[{timezone.now():%H:%M:%S}] Готово за {dt} мс. "
                f"Добавлено: {self.stats.added}, обновлено: {self.stats.updated}, "
                f"пропущено: {self.stats.skipped}, всего: {self.stats.total}.")

    def download(self):
        """Скачать zip с репозиторием. Переопределяется, если источник не zip."""
        self.stats.log_line(f"GET {self.archive_url}")
        req = urlreq.Request(self.archive_url, headers={
            "User-Agent": "ISOB-SignatureLoader/1.0",
            "Accept": "application/zip",
        })
        with urlreq.urlopen(req, timeout=120) as resp:
            return resp.read()

    def process_archive(self, archive_bytes):
        """Распаковать архив, пройти по нужной подпапке."""
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
            for item in self.iter_archive_files(zf):
                self.stats.total += 1
                try:
                    self.process_file(item)
                except Exception as ex:
                    self.stats.skipped += 1
                    self.stats.log_line(f"[SKIP] {item.name}: {ex}")

    def iter_archive_files(self, zf):
        """Переопределяется в наследнике."""
        raise NotImplementedError

    def process_file(self, item):
        """Переопределяется в наследнике."""
        raise NotImplementedError

    # --- служебное ---

    def _save_rule(self, slug, name, description, kind, severity, yaml_text,
                   attack=None, owasp=None):
        """Создать или обновить Rule. Импортированные правила сохраняем
        в состоянии testing - чтобы аналитик посмотрел перед включением."""
        slug = slug[:100]
        rule, created = Rule.objects.get_or_create(
            organization=self.organization,
            slug=slug,
            defaults={
                "name": name[:300],
                "description": description,
                "kind": kind,
                "severity": severity,
                "state": Rule.State.TESTING,
                "attack_techniques": attack or [],
                "owasp": owasp or [],
                "sigma_yaml": yaml_text,
            },
        )
        if created:
            RuleVersion.objects.create(
                rule=rule, version=1,
                sigma_yaml=yaml_text, author=self.user)
            self.stats.added += 1
            return

        # Уже было - обновим YAML, если изменился
        if rule.sigma_yaml.strip() != yaml_text.strip():
            rule.version += 1
            rule.name = name[:300]
            rule.description = description
            rule.kind = kind
            rule.severity = severity
            rule.attack_techniques = attack or []
            rule.owasp = owasp or []
            rule.sigma_yaml = yaml_text
            rule.exec_status = ""
            rule.save()
            RuleVersion.objects.create(
                rule=rule, version=rule.version,
                sigma_yaml=yaml_text, author=self.user)
            self.stats.updated += 1
        else:
            self.stats.skipped += 1

    @staticmethod
    def _make_slug(prefix, title):
        base = slugify(title, allow_unicode=False)[:80] or "rule"
        return f"{prefix}-{base}"
