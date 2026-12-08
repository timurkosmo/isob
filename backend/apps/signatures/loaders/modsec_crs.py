# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Конвертер правил OWASP ModSecurity Core Rule Set в формат Sigma.

CRS написан на языке SecRule. Для нас интересны правила вида:
    SecRule ARGS "@rx ПАТТЕРН" \\
        "id:942100, phase:2, deny, msg:'SQL Injection Attack Detected', \\
         tag:'application-multi', tag:'OWASP_CRS/WEB_ATTACK/SQL_INJECTION', ..."

Из каждого такого правила делаем Sigma-правило вида:

    title: ModSec 942100 - SQL Injection Attack Detected
    description: ...
    detection:
      v1:
        url.query|re: 'ПАТТЕРН'
      v2:
        http.request.body|re: 'ПАТТЕРН'
      condition: v1 or v2
    level: critical / high / medium
    tags: [attack.t1190]
"""
import re
import yaml

from apps.rules.models import Rule
from .base import BaseLoader


# Файлы CRS, которые имеет смысл обрабатывать. Остальные (initialization,
# correlation, response-processing) - служебные.
CRS_FILES_WHITELIST = [
    "REQUEST-941-APPLICATION-ATTACK-XSS",
    "REQUEST-942-APPLICATION-ATTACK-SQLI",
    "REQUEST-944-APPLICATION-ATTACK-JAVA",
    "REQUEST-932-APPLICATION-ATTACK-RCE",
    "REQUEST-933-APPLICATION-ATTACK-PHP",
    "REQUEST-930-APPLICATION-ATTACK-LFI",
    "REQUEST-931-APPLICATION-ATTACK-RFI",
    "REQUEST-934-APPLICATION-ATTACK-GENERIC",
]


# Категория по номеру правила → severity + ATT&CK/OWASP
CATEGORY_MAP = {
    "930": ("LFI",  Rule.Severity.HIGH,     ["T1083"], ["A01"]),
    "931": ("RFI",  Rule.Severity.HIGH,     ["T1105"], ["A08"]),
    "932": ("RCE",  Rule.Severity.CRITICAL, ["T1059"], ["A03"]),
    "933": ("PHP",  Rule.Severity.HIGH,     ["T1059"], ["A03"]),
    "934": ("Generic", Rule.Severity.HIGH,  ["T1190"], ["A03"]),
    "941": ("XSS",  Rule.Severity.HIGH,     ["T1059.007"], ["A03"]),
    "942": ("SQLi", Rule.Severity.CRITICAL, ["T1190"], ["A03"]),
    "944": ("Java", Rule.Severity.HIGH,     ["T1059"], ["A03"]),
}


SECRULE_RE = re.compile(
    r'SecRule\s+(?P<targets>[A-Z_|:\.\-\d,]+)\s+"@rx\s+(?P<pattern>.+?)"\s*\\?\s*'
    r'"(?P<opts>.+?)"',
    re.DOTALL,
)

ID_RE  = re.compile(r"\bid:(\d+)")
MSG_RE = re.compile(r"\bmsg:'([^']+)'")
SEV_RE = re.compile(r"\bseverity:'?(\w+)'?")

SEV_FROM_CRS = {
    "CRITICAL": Rule.Severity.CRITICAL,
    "ERROR":    Rule.Severity.HIGH,
    "WARNING":  Rule.Severity.MEDIUM,
    "NOTICE":   Rule.Severity.LOW,
}


class ModSecCRSLoader(BaseLoader):
    """
    Для скачивания берём официальный релиз CRS с GitHub.
    Актуальный тег - в документации проекта. Если недоступен - пробуем master.
    """
    archive_url = "https://codeload.github.com/coreruleset/coreruleset/zip/refs/heads/main"
    source_key = "crs"
    slug_prefix = "modsec"
    max_rules = 500

    def iter_archive_files(self, zf):
        for info in zf.infolist():
            if info.is_dir():
                continue
            name = info.filename
            if not name.endswith(".conf"):
                continue
            if "/rules/" not in name:
                continue
            base = name.rsplit("/", 1)[-1].rsplit(".", 1)[0]
            if not any(base.startswith(w) for w in CRS_FILES_WHITELIST):
                continue
            yield info

    def process_archive(self, archive_bytes):
        import io, zipfile
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as zf:
            for info in self.iter_archive_files(zf):
                try:
                    with zf.open(info) as f:
                        content = f.read().decode("utf-8", errors="replace")
                    self._process_conf(info.filename, content)
                except Exception as ex:
                    self.stats.log_line(f"[SKIP file] {info.filename}: {ex}")

    def _process_conf(self, filename, content):
        # Склеиваем строки, оканчивающиеся на \ - SecRule может быть многострочным
        content = re.sub(r"\\\s*\n\s*", " ", content)

        count_in_file = 0
        for m in SECRULE_RE.finditer(content):
            self.stats.total += 1
            self._tick()
            if self.stats.added + self.stats.updated >= self.max_rules:
                self.stats.log_line(
                    f"[INFO] Достигнут лимит {self.max_rules} правил")
                return
            try:
                self._process_secrule(m)
                count_in_file += 1
            except Exception as ex:
                self.stats.skipped += 1
                self.stats.log_line(
                    f"[SKIP rule] {filename}: {ex}")

        if count_in_file:
            self.stats.log_line(
                f"[FILE] {filename}: {count_in_file} правил")

    def _process_secrule(self, match):
        targets = match.group("targets")
        pattern = match.group("pattern").strip()
        opts = match.group("opts")

        rule_id_m = ID_RE.search(opts)
        if not rule_id_m:
            raise ValueError("нет id")
        rule_id = rule_id_m.group(1)
        category_key = rule_id[:3]

        msg_m = MSG_RE.search(opts)
        msg = msg_m.group(1) if msg_m else f"CRS rule {rule_id}"

        category_name, severity, attack, owasp = CATEGORY_MAP.get(
            category_key,
            ("Generic", Rule.Severity.MEDIUM, [], []))

        sev_m = SEV_RE.search(opts)
        if sev_m:
            key = sev_m.group(1).upper()
            severity = SEV_FROM_CRS.get(key, severity)

        # Экранируем одинарную кавычку внутри YAML-строки, если есть.
        yaml_pattern = pattern.replace("'", "''")

        detection_blocks = []
        # URL query - почти всегда применимо
        if "ARGS" in targets or "QUERY_STRING" in targets:
            detection_blocks.append(("url_query",
                "url.query|re", yaml_pattern))
        if "REQUEST_BODY" in targets or "ARGS_POST" in targets \
                or "ARGS" in targets:
            detection_blocks.append(("body",
                "http.request.body|re", yaml_pattern))
        if "REQUEST_URI" in targets or "REQUEST_FILENAME" in targets \
                or "REQUEST_URI_RAW" in targets:
            detection_blocks.append(("url_path",
                "url.path|re", yaml_pattern))
        if "REQUEST_HEADERS" in targets:
            detection_blocks.append(("headers",
                "http.request.headers|re", yaml_pattern))

        if not detection_blocks:
            raise ValueError(f"цели не поддерживаются: {targets}")

        # Собираем Sigma-правило руками, а не через yaml.dump,
        # потому что нам важно сохранить |re и кавычки.
        selectors = []
        for name, field, pat in detection_blocks:
            selectors.append(f"  {name}:\n    {field}: '{pat}'")

        selector_names = [b[0] for b in detection_blocks]
        condition = " or ".join(selector_names) if len(selector_names) > 1 \
                    else selector_names[0]

        yaml_text = (
            f"title: ModSec {rule_id} - {msg}\n"
            f"id: modsec-{rule_id}\n"
            f"description: >-\n"
            f"  Правило OWASP ModSecurity Core Rule Set {rule_id}, категория {category_name}.\n"
            f"  Источник: {msg}\n"
            f"logsource:\n"
            f"  product: web\n"
            f"detection:\n"
            + "\n".join(selectors) + "\n"
            f"  condition: {condition}\n"
            f"level: {severity}\n"
            f"tags:\n"
            + "".join(f"  - attack.{t.lower()}\n" for t in attack)
        )

        slug = f"{self.slug_prefix}-{rule_id}"
        name = f"ModSec {rule_id}: {msg}"[:300]
        description = (
            f"Правило OWASP ModSecurity Core Rule Set, идентификатор {rule_id}. "
            f"Категория: {category_name}. Обнаруживает: {msg}."
        )

        self._save_rule(
            slug=slug,
            name=name,
            description=description,
            kind=Rule.Kind.SIMPLE,
            severity=severity,
            yaml_text=yaml_text,
            attack=attack,
            owasp=owasp,
        )
