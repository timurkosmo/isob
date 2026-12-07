# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Упрощённый парсер и исполнитель Sigma-правил.

Поддерживает:
  - селектор-словарь (условия через AND) и список словарей (через OR);
  - модификаторы contains, startswith, endswith, re, all, cased;
  - wildcard * и ? в значениях, null как «поле отсутствует»;
  - condition: and, or, not, скобки, "1 of sel_*", "all of them";
  - пороги: "selection | count() by source.ip > N", count(поле),
    count_distinct(поле);
  - поле hour для ограничения по часам суток (UTC);
  - модификатор in_list: значение поля есть в табличном списке организации;
  - имена полей SigmaHQ для веб-логов переводятся в ECS (FIELD_MAP).

Условие разбирается в дерево один раз при загрузке правила и затем
вычисляется обходом дерева. eval не используется.
Правило с неподдерживаемым синтаксисом не загружается (UnsupportedRule).
"""
import fnmatch
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

log = logging.getLogger("correlator.sigma")

# Табличные списки: {organization_id: {имя списка в нижнем регистре: {значения}}}.
# Заполняет коррелятор при перезагрузке правил (main.load_lists).
LISTS = {}


def set_lists(data):
    global LISTS
    LISTS = data

TIMEFRAME_RE = re.compile(r"^(\d+)([smhd])$")

# Поля SigmaHQ (категории webserver, proxy) -> поля ECS наших событий
FIELD_MAP = {
    "c-ip": "source.ip",
    "src_ip": "source.ip",
    "dst_ip": "destination.ip",
    "cs-method": "http.request.method",
    "sc-status": "http.response.status_code",
    "cs-uri-stem": "url.path",
    "c-uri-stem": "url.path",
    "cs-uri-query": "url.query",
    "c-uri-query": "url.query",
    "cs-uri": "url.full",
    "c-uri": "url.full",
    "c-useragent": "user_agent.original",
    "cs-user-agent": "user_agent.original",
    "cs-referrer": "http.request.referrer",
    "cs-host": "url.domain",
    "cs-bytes": "http.request.bytes",
    "sc-bytes": "http.response.bytes",
    "cs-username": "user.name",
}

SUPPORTED_MODIFIERS = {"contains", "startswith", "endswith", "re", "all", "cased", "in_list"}


class UnsupportedRule(ValueError):
    """Правило использует синтаксис, который коррелятор не исполняет."""


# ---------- доступ к полям события ----------

def get_field(event: dict, path: str) -> Any:
    """'http.response.status_code' -> event['http']['response']['status_code'].
    Если вложенного пути нет, пробуем плоский ключ 'url.path'."""
    cur = event
    for part in path.split("."):
        if not isinstance(cur, dict):
            cur = None
            break
        cur = cur.get(part)
        if cur is None:
            break
    if cur is None and isinstance(event, dict) and path in event:
        return event[path]
    return cur


def _event_hour(event):
    ts = event.get("@timestamp")
    if not ts:
        return None
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00")).hour
    except ValueError:
        return None


# ---------- значения -> регулярные выражения ----------

def _wildcard_to_regex(value: str) -> str:
    """Sigma: * - любая строка, ? - один символ, \\* и \\? - буквально."""
    out, i = [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value) and value[i + 1] in "*?\\":
            out.append(re.escape(value[i + 1]))
            i += 2
            continue
        if ch == "*":
            out.append(".*")
        elif ch == "?":
            out.append(".")
        else:
            out.append(re.escape(ch))
        i += 1
    return "".join(out)


def _compile_value(value, mode, cased):
    if isinstance(value, (dict, list)):
        raise UnsupportedRule("вложенные значения не поддерживаются")
    flags = 0 if cased else re.IGNORECASE
    if mode == "re":
        try:
            return re.compile(str(value), flags)
        except re.error as ex:
            raise UnsupportedRule(f"регулярное выражение не компилируется: {ex}")
    pat = _wildcard_to_regex(str(value))
    if mode == "equals":
        pat = r"\A" + pat + r"\Z"
    elif mode == "startswith":
        pat = r"\A" + pat
    elif mode == "endswith":
        pat = pat + r"\Z"
    return re.compile(pat, flags | re.DOTALL)


# ---------- проверка одного поля ----------

@dataclass
class Matcher:
    path: str
    patterns: list
    expect_null: bool = False
    all_mode: bool = False
    hours: frozenset = None
    lists: tuple = None

    def match(self, event: dict) -> bool:
        if self.hours is not None:
            h = _event_hour(event)
            return h is not None and h in self.hours
        if self.lists is not None:
            actual = get_field(event, self.path)
            if actual in (None, ""):
                return False
            org_lists = LISTS.get(event.get("organization_id"), {})
            values = actual if isinstance(actual, list) else [actual]
            return any(str(v).strip().lower() in org_lists.get(n, ())
                       for n in self.lists for v in values)

        actual = get_field(event, self.path)
        if actual is None:
            return self.expect_null
        if actual == "" and self.expect_null:
            return True
        if not self.patterns:
            return False

        texts = [str(v) for v in (actual if isinstance(actual, list) else [actual])]

        def hit(rx):
            return any(rx.search(t) for t in texts)

        if self.all_mode:
            return all(hit(rx) for rx in self.patterns)
        return any(hit(rx) for rx in self.patterns)


def _build_matcher(field_spec: str, expected) -> Matcher:
    name, *mods = str(field_spec).split("|")
    bad = [m for m in mods if m not in SUPPORTED_MODIFIERS]
    if bad:
        raise UnsupportedRule(f"модификатор {'|'.join(bad)} в поле {name}")

    path = FIELD_MAP.get(name, name)
    values = expected if isinstance(expected, list) else [expected]

    if "in_list" in mods:
        # значение - имя табличного списка организации
        return Matcher(path=path, patterns=[],
                       lists=tuple(str(v).strip().lower() for v in values if v is not None))

    if path == "hour":
        try:
            return Matcher(path=path, patterns=[],
                           hours=frozenset(int(v) for v in values))
        except (TypeError, ValueError):
            raise UnsupportedRule("hour: ожидаются числа")

    mode = next((m for m in mods if m in ("contains", "startswith", "endswith", "re")),
                "equals")
    return Matcher(
        path=path,
        patterns=[_compile_value(v, mode, "cased" in mods) for v in values if v is not None],
        expect_null=any(v is None for v in values),
        all_mode="all" in mods,
    )


# ---------- селектор ----------

@dataclass
class Selector:
    """Именованный блок detection. branches - ветки через OR,
    внутри ветки условия через AND."""
    name: str
    branches: list

    def matches(self, event: dict) -> bool:
        return any(all(m.match(event) for m in br) for br in self.branches)


def _build_selector(name: str, body) -> Selector:
    if isinstance(body, dict):
        items = [body]
    elif isinstance(body, list) and body and all(isinstance(x, dict) for x in body):
        items = body
    elif isinstance(body, (list, str)):
        raise UnsupportedRule(f"селектор {name}: поиск по ключевым словам не поддерживается")
    else:
        raise UnsupportedRule(f"селектор {name}: неизвестный формат")
    if any(not item for item in items):
        raise UnsupportedRule(f"селектор {name}: пустой блок")
    return Selector(name=name,
                    branches=[[_build_matcher(k, v) for k, v in item.items()]
                              for item in items])


# ---------- условие: разбор в дерево ----------

_TOKEN_RE = re.compile(r"\(|\)|[^\s()]+")


class _Parser:
    """Рекурсивный спуск. Приоритет: or < and < not.

    expr   := term ('or' term)*
    term   := factor ('and' factor)*
    factor := 'not' factor | '(' expr ')' | ('1'|'any'|'all') 'of' шаблон | имя
    """

    def __init__(self, text, names):
        self.tokens = _TOKEN_RE.findall(text)
        self.pos = 0
        self.names = names

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self):
        tok = self.peek()
        if tok is None:
            raise UnsupportedRule("условие оборвано")
        self.pos += 1
        return tok

    def parse(self):
        node = self.expr()
        if self.peek() is not None:
            raise UnsupportedRule(f"лишний токен в условии: {self.peek()}")
        return node

    def expr(self):
        items = [self.term()]
        while (self.peek() or "").lower() == "or":
            self.take()
            items.append(self.term())
        return items[0] if len(items) == 1 else ("or", items)

    def term(self):
        items = [self.factor()]
        while (self.peek() or "").lower() == "and":
            self.take()
            items.append(self.factor())
        return items[0] if len(items) == 1 else ("and", items)

    def factor(self):
        tok = self.take()
        low = tok.lower()
        if low == "not":
            return ("not", self.factor())
        if tok == "(":
            node = self.expr()
            if self.take() != ")":
                raise UnsupportedRule("нет закрывающей скобки")
            return node
        if low in ("1", "any", "all") and (self.peek() or "").lower() == "of":
            self.take()
            pattern = self.take()
            if pattern.lower() == "them":
                pattern = "*"
            if not any(fnmatch.fnmatchcase(n, pattern) for n in self.names):
                raise UnsupportedRule(f"нет селекторов под шаблон {pattern}")
            return ("of", "all" if low == "all" else "any", pattern)
        if low in ("and", "or", ")"):
            raise UnsupportedRule(f"неожиданный токен: {tok}")
        if tok not in self.names:
            raise UnsupportedRule(f"в условии неизвестный селектор: {tok}")
        return ("sel", tok)


def _evaluate(node, is_match, names) -> bool:
    kind = node[0]
    if kind == "sel":
        return is_match(node[1])
    if kind == "not":
        return not _evaluate(node[1], is_match, names)
    if kind == "and":
        return all(_evaluate(x, is_match, names) for x in node[1])
    if kind == "or":
        return any(_evaluate(x, is_match, names) for x in node[1])
    if kind == "of":
        matched = [n for n in names if fnmatch.fnmatchcase(n, node[2])]
        check = all if node[1] == "all" else any
        return check(is_match(n) for n in matched)
    raise ValueError(f"неизвестный узел {kind}")


@dataclass
class BoolCondition:
    tree: tuple
    names: list

    def evaluate(self, selector_matches: dict) -> bool:
        return _evaluate(self.tree, lambda n: bool(selector_matches.get(n)), self.names)


@dataclass
class ThresholdCondition:
    """selection | count() by source.ip > 20"""
    where: BoolCondition
    agg: str          # count | count_distinct
    agg_field: str    # для count_distinct
    group_by: str     # поле группировки, может быть ""
    op: str           # > >= < <= ==
    threshold: int


AGG_RE = re.compile(
    r"^(?P<fn>count|count_distinct)\(\s*(?P<field>[\w.\-]*)\s*\)\s*"
    r"(?:by\s+(?P<group>[\w.\-]+)\s*)?"
    r"(?P<op>>=|<=|==|>|<)\s*(?P<n>\d+)$")


def _parse_condition(text: str, names: list):
    if "|" not in text:
        return BoolCondition(_Parser(text, names).parse(), names)

    where_text, agg_text = text.split("|", 1)
    m = AGG_RE.match(agg_text.strip())
    if not m:
        raise UnsupportedRule(f"агрегация не поддерживается: {agg_text.strip()}")
    agg_field = FIELD_MAP.get(m["field"], m["field"])
    # count(поле) в Sigma означает число различных значений поля
    agg = "count_distinct" if (m["fn"] == "count_distinct" or agg_field) else "count"
    if agg == "count_distinct" and not agg_field:
        raise UnsupportedRule("count_distinct без поля")
    group = FIELD_MAP.get(m["group"], m["group"]) if m["group"] else ""
    return ThresholdCondition(
        where=BoolCondition(_Parser(where_text, names).parse(), names),
        agg=agg, agg_field=agg_field, group_by=group,
        op=m["op"], threshold=int(m["n"]))


def _parse_timeframe(tf: str) -> int:
    """'5m' -> 300 секунд"""
    m = TIMEFRAME_RE.match(tf.strip()) if tf else None
    if not m:
        return 0
    return int(m.group(1)) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


# ---------- правило ----------

@dataclass
class ParsedRule:
    rule_id: int
    name: str
    severity: str
    selectors: list = field(default_factory=list)
    condition: Any = None
    timeframe_sec: int = 0

    def __post_init__(self):
        self._by_name = {s.name: s for s in self.selectors}

    @property
    def is_threshold(self):
        return isinstance(self.condition, ThresholdCondition)

    def selector_by_name(self, name):
        return self._by_name.get(name)

    def matches_where(self, event: dict) -> bool:
        """Булева часть условия. Селекторы вычисляются лениво и не более раза."""
        cond = self.condition.where if self.is_threshold else self.condition
        cache = {}

        def is_match(n):
            if n not in cache:
                cache[n] = self._by_name[n].matches(event)
            return cache[n]

        return _evaluate(cond.tree, is_match, cond.names)


def parse_sigma_ex(rule_id: int, name: str, severity: str, yaml_text: str):
    """(ParsedRule, "") или (None, причина, почему правило не исполняется)."""
    import yaml
    try:
        data = yaml.safe_load(yaml_text)
    except yaml.YAMLError as ex:
        return None, "невалидный YAML: " + " ".join(str(ex).split())[:300]
    if not isinstance(data, dict) or not isinstance(data.get("detection"), dict):
        return None, "нет блока detection"

    detection = dict(data["detection"])
    timeframe = _parse_timeframe(str(detection.pop("timeframe", "") or ""))
    cond_text = detection.pop("condition", "")
    if isinstance(cond_text, list):
        cond_text = " or ".join(f"({c})" for c in cond_text)
    cond_text = str(cond_text or "").strip()

    try:
        selectors = [_build_selector(str(k), v) for k, v in detection.items()]
        if not selectors:
            raise UnsupportedRule("нет селекторов")
        names = [s.name for s in selectors]
        if not cond_text:
            if len(names) != 1:
                raise UnsupportedRule("нет condition, а селекторов несколько")
            cond_text = names[0]
        condition = _parse_condition(cond_text, names)
    except UnsupportedRule as ex:
        return None, str(ex)

    return ParsedRule(rule_id=rule_id, name=name, severity=severity,
                      selectors=selectors, condition=condition,
                      timeframe_sec=timeframe), ""


def parse_sigma(rule_id: int, name: str, severity: str, yaml_text: str):
    """Возвращает ParsedRule или None, если правило не может исполняться."""
    parsed, err = parse_sigma_ex(rule_id, name, severity, yaml_text)
    if err:
        log.warning("rule %s (%s) пропущено: %s", rule_id, name, err)
    return parsed
