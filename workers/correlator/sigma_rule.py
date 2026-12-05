# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Упрощённый парсер и исполнитель Sigma-правил.

Поддерживает:
  - Селекторы с модификаторами: contains, startswith, endswith, re, all
  - Логику condition: простое имя селектора, 'and'/'or'/'not', скобки
  - Пороги: 'selection | count() by source.ip > N' с timeframe NNm/NNh
  - Специальные детекции: hour: [...]

Не поддерживает полную спецификацию SigmaHQ — достаточно для демо-правил.
"""
import re
import logging
from dataclasses import dataclass, field
from typing import Any, Callable

log = logging.getLogger("correlator.sigma")

TIMEFRAME_RE = re.compile(r"^(\d+)([smhd])$")

# ---------- извлечение значения по пути ----------

def get_field(event: dict, path: str) -> Any:
    """ 'http.response.status_code' → event['http']['response']['status_code'] """
    cur = event
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
        if cur is None:
            return None
    return cur


# ---------- матчеры значений ----------

def _as_list(v):
    if v is None: return []
    return v if isinstance(v, (list, tuple)) else [v]


def _match_one(actual, expected, mod: str) -> bool:
    """Проверяет одно значение против ожидаемого с учётом модификатора."""
    if actual is None:
        return False
    a_str = str(actual)
    e_str = str(expected)

    if mod == "equals":
        return a_str == e_str or actual == expected
    if mod == "contains":
        return e_str.lower() in a_str.lower()
    if mod == "startswith":
        return a_str.lower().startswith(e_str.lower())
    if mod == "endswith":
        return a_str.lower().endswith(e_str.lower())
    if mod == "re":
        try:
            return bool(re.search(e_str, a_str, re.IGNORECASE))
        except re.error:
            return False
    return False


def _match_field(event, field_spec: str, expected) -> bool:
    """field_spec — 'url.path' или 'url.path|contains' или 'url.path|contains|all'
    expected — значение, список значений, или список (для all)."""
    parts = field_spec.split("|")
    field_path = parts[0]
    modifiers = parts[1:]

    mod = "equals"
    all_mode = False
    for m in modifiers:
        if m == "all":
            all_mode = True
        else:
            mod = m

    actual = get_field(event, field_path)
    expected_list = _as_list(expected)

    if all_mode:
        # все значения должны совпасть
        return all(_match_one(actual, exp, mod) for exp in expected_list)
    else:
        # любое
        return any(_match_one(actual, exp, mod) for exp in expected_list)


# ---------- селектор ----------

@dataclass
class Selector:
    """Один именованный блок селекции (selection, filter1 и т.д.).
    
    Содержит набор условий `field_spec → expected`.
    Все условия внутри селектора объединяются через AND.
    """
    name: str
    conditions: list  # list of (field_spec, expected)

    def matches(self, event: dict) -> bool:
        for field_spec, expected in self.conditions:
            # Специальный случай — поле 'hour' проверяется против локального часа
            if field_spec.split("|")[0] == "hour":
                hour = _extract_hour(event)
                if hour is None:
                    return False
                if hour not in _as_list(expected):
                    return False
                continue
            if not _match_field(event, field_spec, expected):
                return False
        return True


def _extract_hour(event):
    ts = event.get("@timestamp")
    if not ts:
        return None
    try:
        from datetime import datetime
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).hour
    except Exception:
        return None


# ---------- условие (condition) ----------

COND_COUNT_RE = re.compile(
    r"^\s*(\w+)\s*\|\s*count\(\)\s*(?:by\s+([\w\.]+))?\s*(>|>=|<|<=|==)\s*(\d+)\s*$"
)
COND_COUNT_DISTINCT_RE = re.compile(
    r"^\s*(\w+)\s*\|\s*count_distinct\(([\w\.]+)\)\s*(?:by\s+([\w\.]+))?\s*(>|>=|<|<=|==)\s*(\d+)\s*$"
)


@dataclass
class ThresholdCondition:
    """selection | count() by source.ip > 20"""
    selector_name: str
    agg: str          # "count" | "count_distinct"
    agg_field: str    # для count_distinct
    group_by: str     # поле группировки (может быть "")
    op: str           # > >= < <= ==
    threshold: int


@dataclass
class BoolCondition:
    """Простое булево выражение над именами селекторов.
    
    Представляется как список токенов для вычисления:
    [('sel', 'selection'), ('op', 'and'), ('op', 'not'), ('sel', 'filter1')]
    """
    tokens: list

    def evaluate(self, selector_matches: dict) -> bool:
        # Преобразуем в Python-выражение: имя селектора → "True"/"False"
        expr_parts = []
        for kind, val in self.tokens:
            if kind == "sel":
                expr_parts.append("True" if selector_matches.get(val) else "False")
            elif kind == "op":
                mapping = {"and": "and", "or": "or", "not": "not"}
                expr_parts.append(mapping.get(val, val))
            elif kind == "paren":
                expr_parts.append(val)
        try:
            return bool(eval(" ".join(expr_parts)))
        except Exception:
            return False


def _parse_condition(cond_str: str):
    """Разбирает строку condition. Возвращает ThresholdCondition или BoolCondition."""
    cond_str = cond_str.strip()

    m = COND_COUNT_DISTINCT_RE.match(cond_str)
    if m:
        return ThresholdCondition(
            selector_name=m.group(1), agg="count_distinct",
            agg_field=m.group(2), group_by=m.group(3) or "",
            op=m.group(4), threshold=int(m.group(5)))

    m = COND_COUNT_RE.match(cond_str)
    if m:
        return ThresholdCondition(
            selector_name=m.group(1), agg="count", agg_field="",
            group_by=m.group(2) or "", op=m.group(3),
            threshold=int(m.group(4)))

    # Булево выражение
    tokens = []
    word_re = re.compile(r"\w+")
    i = 0
    while i < len(cond_str):
        c = cond_str[i]
        if c.isspace():
            i += 1; continue
        if c in "()":
            tokens.append(("paren", c)); i += 1; continue
        m = word_re.match(cond_str, i)
        if m:
            w = m.group(0).lower()
            if w in ("and", "or", "not"):
                tokens.append(("op", w))
            else:
                tokens.append(("sel", w))
            i = m.end()
        else:
            i += 1
    return BoolCondition(tokens=tokens)


def _parse_timeframe(tf: str) -> int:
    """'5m' → 300 секунд"""
    if not tf: return 0
    m = TIMEFRAME_RE.match(tf.strip())
    if not m: return 0
    n = int(m.group(1))
    unit = m.group(2)
    return n * {"s":1, "m":60, "h":3600, "d":86400}[unit]


# ---------- правило ----------

@dataclass
class ParsedRule:
    rule_id: int
    name: str
    severity: str
    selectors: list = field(default_factory=list)
    condition: object = None
    timeframe_sec: int = 0

    @property
    def is_threshold(self):
        return isinstance(self.condition, ThresholdCondition)

    def selector_by_name(self, name):
        for s in self.selectors:
            if s.name == name:
                return s
        return None


def parse_sigma(rule_id: int, name: str, severity: str, yaml_text: str):
    """Парсит YAML-правило. Возвращает ParsedRule или None при ошибке."""
    import yaml
    try:
        data = yaml.safe_load(yaml_text)
    except Exception as ex:
        log.warning("rule %s: invalid YAML: %s", rule_id, ex)
        return None

    if not isinstance(data, dict):
        return None

    detection = data.get("detection") or {}
    if not isinstance(detection, dict):
        return None

    timeframe_sec = _parse_timeframe(str(detection.pop("timeframe", "") or ""))
    cond_str = detection.pop("condition", "")

    selectors = []
    for sel_name, sel_body in detection.items():
        if not isinstance(sel_body, dict):
            continue
        # Пропустим служебные ключи, но обычно всё в dict
        conditions = []
        for field_spec, expected in sel_body.items():
            conditions.append((field_spec, expected))
        selectors.append(Selector(name=sel_name, conditions=conditions))

    cond = _parse_condition(cond_str) if cond_str else None

    return ParsedRule(
        rule_id=rule_id, name=name, severity=severity,
        selectors=selectors, condition=cond,
        timeframe_sec=timeframe_sec,
    )
