# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Парсер syslog-сообщений: поддерживает RFC 5424 и BSD (RFC 3164).

Возвращает dict с полями:
  pri, facility, severity, ts (iso), host, program, msg, token, structured
"""
import re
from datetime import datetime, timezone

RFC5424_RE = re.compile(
    r"^<(?P<pri>\d+)>(?P<ver>\d+)\s+"
    r"(?P<ts>\S+)\s+(?P<host>\S+)\s+(?P<app>\S+)\s+"
    r"(?P<pid>\S+)\s+(?P<msgid>\S+)\s+"
    r"(?P<sd>-|\[.+?\](?:\s*\[.+?\])*)\s?(?P<msg>.*)$"
)

RFC3164_RE = re.compile(
    r"^<(?P<pri>\d+)>"
    r"(?P<ts>[A-Za-z]{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<tag>[^:\[\s]+)(?:\[(?P<pid>\d+)\])?:\s?"
    r"(?P<msg>.*)$"
)

STRUCTURED_RE = re.compile(r"\[(?P<id>[^\s\]]+)(?P<params>[^\]]*)\]")
PARAM_RE = re.compile(r'(\w+)="((?:\\.|[^"\\])*)"')


def parse_structured(sd: str):
    """Возвращает {id: {key: value}}."""
    out = {}
    if not sd or sd == "-":
        return out
    for m in STRUCTURED_RE.finditer(sd):
        sid = m.group("id")
        params = {}
        for pm in PARAM_RE.finditer(m.group("params") or ""):
            params[pm.group(1)] = pm.group(2).replace('\\"', '"')
        out[sid] = params
    return out


def _decode_pri(pri_s: str):
    try:
        pri = int(pri_s)
    except ValueError:
        return 16, 6
    facility = pri >> 3
    severity = pri & 7
    return facility, severity


def _parse_ts_rfc5424(ts: str) -> str:
    try:
        # формат ISO8601
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).astimezone(timezone.utc).isoformat()
    except Exception:
        return datetime.now(timezone.utc).isoformat()


def _parse_ts_rfc3164(ts: str) -> str:
    try:
        now = datetime.now(timezone.utc)
        parsed = datetime.strptime(f"{now.year} {ts}", "%Y %b %d %H:%M:%S")
        return parsed.replace(tzinfo=timezone.utc).isoformat()
    except Exception:
        return datetime.now(timezone.utc).isoformat()


def parse(line: str):
    """Пытается разобрать строку. Возвращает dict или None."""
    line = line.strip()
    if not line:
        return None

    m = RFC5424_RE.match(line)
    if m:
        d = m.groupdict()
        facility, severity = _decode_pri(d["pri"])
        structured = parse_structured(d["sd"])
        token = ""
        for sid, params in structured.items():
            if "token" in params:
                token = params["token"]; break
        return {
            "format":    "rfc5424",
            "facility":  facility,
            "severity":  severity,
            "ts":        _parse_ts_rfc5424(d["ts"]),
            "host":      d["host"] if d["host"] != "-" else "",
            "program":   d["app"] if d["app"] != "-" else "",
            "pid":       d["pid"] if d["pid"] != "-" else "",
            "msgid":     d["msgid"] if d["msgid"] != "-" else "",
            "structured": structured,
            "token":     token,
            "msg":       d["msg"] or "",
        }

    m = RFC3164_RE.match(line)
    if m:
        d = m.groupdict()
        facility, severity = _decode_pri(d["pri"])
        # Для BSD-формата токен может быть в теге: "nginx-SIEM-токен"
        tag = d["tag"] or ""
        token = ""
        if "-ISOB-" in tag:
            tag, _, token = tag.partition("-ISOB-")
        return {
            "format":    "rfc3164",
            "facility":  facility,
            "severity":  severity,
            "ts":        _parse_ts_rfc3164(d["ts"]),
            "host":      d["host"],
            "program":   tag,
            "pid":       d["pid"] or "",
            "msgid":     "",
            "structured": {},
            "token":     token,
            "msg":       d["msg"] or "",
        }

    # Фоллбек — просто сырое сообщение
    return {
        "format":   "raw",
        "facility": 1,
        "severity": 6,
        "ts":       datetime.now(timezone.utc).isoformat(),
        "host":     "",
        "program":  "",
        "pid":      "",
        "msgid":    "",
        "structured": {},
        "token":    "",
        "msg":      line,
    }
