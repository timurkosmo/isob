# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Базовый класс загрузчика правил из открытого источника.

Логика общая: скачиваем архив репозитория как zip (без git),
проходим по файлам, конвертируем каждый в Sigma YAML и Rule.
"""
import io
import os
import logging
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from urllib import request as urlreq

from django.conf import settings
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

    def __init__(self, organization=None, user=None, feed=None, imp_id=None):
        self.organization = organization   # не используется: правила пишутся в общую библиотеку
        self.user = user
        self.feed = feed
        self.imp_id = imp_id
        self.stats = LoadStats()
        self.on_progress = None   # вызывается для сохранения хода загрузки

    def run(self):
        """Главный метод. Возвращает LoadStats."""
        t0 = time.monotonic()
        self.stats.log_line(f"[{timezone.now():%H:%M:%S}] Начало импорта "
                             f"из {self.__class__.__name__}")
        self._tick(force=True)
        try:
            archive_bytes = self.download()
            self.stats.log_line(
                f"[{timezone.now():%H:%M:%S}] Скачан архив, "
                f"{len(archive_bytes) // 1024} КБ")
            self._tick(force=True)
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

    archive_urls = []            # адреса по порядку; если пусто - archive_url
    source_key = "archive"       # имя файла кэша и суффикс SIGNATURES_URL_<KEY>

    def source_urls(self):
        env = os.environ.get(f"SIGNATURES_URL_{self.source_key.upper()}")
        return [env] if env else (self.archive_urls or [self.archive_url])

    def download(self):
        """Архив из кэша (моложе SIGNATURES_CACHE_HOURS) или с сервера.

        Адреса пробуются по очереди. Если скачать не удалось ни с одного,
        используется старый архив из кэша.
        """
        cache_hours = float(os.environ.get("SIGNATURES_CACHE_HOURS") or 6)
        deadline = int(os.environ.get("SIGNATURES_DOWNLOAD_TIMEOUT") or 600)
        cache_dir = Path(settings.MEDIA_ROOT) / "signature_cache"
        cache_dir.mkdir(parents=True, exist_ok=True)
        path = cache_dir / f"{self.source_key}.zip"

        if path.exists() and zipfile.is_zipfile(path):
            age = (time.time() - path.stat().st_mtime) / 3600
            if age < cache_hours:
                self.stats.log_line(f"Архив из кэша {path.name}: {path.stat().st_size // 1024} КБ, "
                                    f"скачан {age:.1f} ч назад")
                return path.read_bytes()

        errors = []
        for url in self.source_urls():
            try:
                self._fetch(url, path, deadline)
                return path.read_bytes()
            except Exception as ex:
                errors.append(f"{url}: {ex}")
                self.stats.log_line(f"[WARN] {url}: {ex}")
        if path.exists() and zipfile.is_zipfile(path):
            self.stats.log_line(f"[WARN] Используется архив из кэша, скачанный "
                                f"{(time.time() - path.stat().st_mtime) / 3600:.1f} ч назад")
            return path.read_bytes()
        raise RuntimeError("Не удалось скачать архив. " + " | ".join(errors)[:1500])

    def _fetch(self, url, path, deadline):
        self.stats.log_line(f"GET {url}")
        req = urlreq.Request(url, headers={"User-Agent": "ISOB-SignatureLoader/1.0"})
        tmp = path.with_suffix(".part")
        t0 = time.monotonic()
        size, next_log = 0, 2 * 1048576
        with urlreq.urlopen(req, timeout=30) as resp, open(tmp, "wb") as out:
            self.stats.log_line(f"Соединение за {time.monotonic() - t0:.1f} с, HTTP {resp.status}")
            self._tick(force=True)
            while True:
                chunk = resp.read(256 * 1024)
                if not chunk:
                    break
                out.write(chunk)
                size += len(chunk)
                spent = time.monotonic() - t0
                if size >= next_log:
                    self.stats.log_line(f"Скачано {size // 1048576} МБ за {spent:.0f} с, "
                                        f"{size / 1024 / max(spent, 0.1):.0f} КБ/с")
                    self._tick(force=True)
                    next_log += 2 * 1048576
                if size > 300 * 1048576:
                    raise RuntimeError("архив больше 300 МБ")
                if spent > deadline:
                    raise RuntimeError(f"скачивание дольше {deadline} с, получено {size // 1024} КБ")
        if not zipfile.is_zipfile(tmp):
            tmp.unlink(missing_ok=True)
            raise RuntimeError("сервер вернул не zip-архив")
        tmp.replace(path)
        self.stats.log_line(f"Скачано {size // 1024} КБ за {time.monotonic() - t0:.1f} с, "
                            f"сохранено в кэш {path.name}")
    def process_archive(self, archive_bytes):
        """Распаковать архив, пройти по нужной подпапке."""
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
            for item in self.iter_archive_files(zf):
                self.stats.total += 1
                self._tick()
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

    def _tick(self, force=False):
        """Сохранить ход загрузки: каждые 25 обработанных файлов или правил."""
        if self.on_progress and (force or self.stats.total % 25 == 0):
            try:
                self.on_progress(self.stats)
            except Exception:
                log.exception("progress save failed")

    def _save_rule(self, slug, name, description, kind, severity, yaml_text,
                   attack=None, owasp=None):
        """Создать или обновить правило общей библиотеки."""
        from ..models import SignatureRule
        slug = slug[:100]
        fields = dict(feed=self.feed, name=name[:300], description=description, kind=kind,
                      severity=severity, attack_techniques=attack or [], owasp=owasp or [])
        lr = SignatureRule.objects.filter(slug=slug).first()
        if lr is None:
            SignatureRule.objects.create(slug=slug, sigma_yaml=yaml_text, last_import_id=self.imp_id,
                                         last_change="added", **fields)
            self.stats.added += 1
        elif lr.sigma_yaml.strip() != yaml_text.strip():
            for k, v in fields.items():
                setattr(lr, k, v)
            lr.sigma_yaml = yaml_text
            lr.version += 1
            lr.last_import_id = self.imp_id
            lr.last_change = "updated"
            lr.save()
            self.stats.updated += 1
        else:
            self.stats.skipped += 1

    @staticmethod
    def _make_slug(prefix, title):
        base = slugify(title, allow_unicode=False)[:80] or "rule"
        return f"{prefix}-{base}"
