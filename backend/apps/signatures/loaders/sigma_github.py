# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Загрузка правил из репозитория SigmaHQ (github.com/SigmaHQ/sigma).

Берём zip-архив ветки master и выбираем из него правила из указанных
подпапок. Правила уже в формате Sigma, преобразование минимальное:
  - проверяем, что YAML валидный;
  - берём title, description, level, tags;
  - вытаскиваем техники ATT&CK из tags вида attack.txxxx;
  - сохраняем как Rule со статусом testing.
"""
import re
import yaml

from apps.rules.models import Rule
from .base import BaseLoader


ATTACK_RE = re.compile(r"attack\.(t\d{4}(?:\.\d{3})?)", re.I)

SEVERITY_MAP = {
    "critical": Rule.Severity.CRITICAL,
    "high":     Rule.Severity.HIGH,
    "medium":   Rule.Severity.MEDIUM,
    "low":      Rule.Severity.LOW,
    "informational": Rule.Severity.LOW,
}


class SigmaHQLoader(BaseLoader):
    archive_url = "https://codeload.github.com/SigmaHQ/sigma/zip/refs/heads/master"
    # архив релиза содержит только правила: в разы меньше и раздаётся с другого CDN
    archive_urls = [
        "https://github.com/SigmaHQ/sigma/releases/latest/download/sigma_all_rules.zip",
        "https://codeload.github.com/SigmaHQ/sigma/zip/refs/heads/master",
    ]
    source_key = "sigmahq"

    # Какие подпапки внутри sigma-master/rules/ обрабатывать.
    # Переопределяется в наследниках.
    subdirs = []

    # Префикс slug для импортированных правил
    slug_prefix = "sigma"

    # Ограничение на количество файлов, чтобы не захламить БД при отладке
    max_files = 500

    def iter_archive_files(self, zf):
        count = 0
        for info in zf.infolist():
            if info.is_dir():
                continue
            if not info.filename.endswith((".yml", ".yaml")):
                continue
            # пропускаем deprecated / unsupported
            lower = info.filename.lower()
            if "deprecated" in lower or "unsupported" in lower:
                continue
            if not self._in_subdirs(info.filename):
                continue
            count += 1
            if count > self.max_files:
                self.stats.log_line(
                    f"[INFO] Достигнут лимит {self.max_files} файлов")
                return
            yield info

    def _in_subdirs(self, path):
        path = "/" + path.lstrip("/")
        for sd in self.subdirs:
            if f"/rules/{sd}/" in path or f"/rules-emerging-threats/{sd}/" in path:
                return True
        return False

    def process_file(self, info):
        with self._zf.open(info) as f:
            data = yaml.safe_load(f)

        if not isinstance(data, dict):
            raise ValueError("не YAML-объект")
        if "detection" not in data:
            raise ValueError("нет блока detection")

        title = (data.get("title") or "").strip()
        if not title:
            raise ValueError("нет title")

        description = (data.get("description") or "").strip()
        level = (data.get("level") or "medium").lower()
        severity = SEVERITY_MAP.get(level, Rule.Severity.MEDIUM)

        tags = data.get("tags") or []
        attack = []
        for t in tags:
            m = ATTACK_RE.search(str(t))
            if m:
                attack.append(m.group(1).upper())

        slug = self._make_slug(self.slug_prefix, title)

        yaml_text = yaml.safe_dump(data, allow_unicode=True,
                                    sort_keys=False, width=100)

        kind = Rule.Kind.THRESHOLD if "timeframe" in str(data.get("detection", {})) \
               else Rule.Kind.SIMPLE

        self._save_rule(
            slug=slug,
            name=title,
            description=description,
            kind=kind,
            severity=severity,
            yaml_text=yaml_text,
            attack=attack,
        )

    def process_archive(self, archive_bytes):
        import io, zipfile
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
            self._zf = zf
            try:
                for item in self.iter_archive_files(zf):
                    self.stats.total += 1
                    self._tick()
                    try:
                        self.process_file(item)
                    except Exception as ex:
                        self.stats.skipped += 1
                        self.stats.log_line(f"[SKIP] {item.filename}: {ex}")
            finally:
                self._zf = None


class SigmaHQWebLoader(SigmaHQLoader):
    """Веб-атаки: SQL-инъекции, XSS, RCE через HTTP, сканеры."""
    slug_prefix = "sigma-web"
    subdirs = ["web", "proxy"]


class SigmaHQAppLoader(SigmaHQLoader):
    """Атаки на приложения и облака."""
    slug_prefix = "sigma-app"
    subdirs = ["application", "cloud"]
