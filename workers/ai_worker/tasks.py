# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Обработчики задач ИИ, кроме summarize_incident (он в main.py)."""
import json
import re
from datetime import datetime, timezone

from client import chat
from crypto import decrypt_key


SEVERITY_RU = {"critical":"Критичное", "high":"Высокое",
               "medium":"Среднее", "low":"Низкое"}


DEFAULT_CLASSIFY_ALERT = (
    "Ты классификатор оповещений SIEM. Прочитай описание и верни строго один "
    "из идентификаторов:\n"
    "- true_positive — реальная атака или подозрительная активность\n"
    "- false_positive — ложное срабатывание\n"
    "- benign — легитимная активность\n"
    "- unknown — недостаточно данных\n\n"
    "Формат ответа: идентификатор, затем через двоеточие короткое обоснование."
)

DEFAULT_TRIAGE = (
    "Ты помощник аналитика SOC. На основе описания оповещения или инцидента "
    "предложи 3-5 конкретных шагов для подтверждения и локализации угрозы. "
    "Ответь нумерованным списком, кратко и по делу."
)

DEFAULT_ENRICH = (
    "Ты обогатитель событий SIEM. Опиши событие 2-4 предложениями: "
    "что произошло, подозрительно ли, требует ли внимания аналитика. "
    "Если событие явно легитимное — скажи прямо."
)


def _call(profile, system_default, user_content, max_tokens=None):
    system = (profile.get("system_prompt") or "").strip() or system_default
    api_key = decrypt_key(profile.get("api_key_encrypted") or "")
    extra_headers = profile.get("extra_headers") or {}
    if not isinstance(extra_headers, dict):
        extra_headers = {}
    return chat(
        base_url=profile["base_url"],
        api_key=api_key,
        model=profile["model_name"],
        messages=[
            {"role": "system", "content": system},
            {"role": "user", "content": user_content},
        ],
        temperature=float(profile["temperature"] or 0.0),
        max_tokens=int(max_tokens or profile["max_tokens"] or 256),
        extra_headers=extra_headers,
        timeout=int(profile["timeout_s"] or 60),
    )


# ---------- classify_alert ----------

def fetch_alert(conn, org_id, alert_id):
    import psycopg2.extras
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("""
            SELECT a.id, a.severity, a.subject_ip, a.subject_user, a.note,
                   a.evidence_count, a.created_at,
                   r.name AS rule_name, r.description AS rule_description,
                   asset.name AS asset_name
              FROM alerts_alert a
         LEFT JOIN rules_rule r  ON r.id = a.rule_id
         LEFT JOIN assets_asset asset ON asset.id = a.asset_id
             WHERE a.id = %s AND a.organization_id = %s
        """, [alert_id, org_id])
        return cur.fetchone()


LABEL_RE = re.compile(r"\b(true_positive|false_positive|benign|unknown)\b", re.I)


def process_classify_alert(conn, job, profile):
    alert_id = (job["payload"] or {}).get("alert_id")
    if not alert_id:
        return False, "no alert_id in payload", {}
    alert = fetch_alert(conn, job["organization_id"], alert_id)
    if not alert:
        return False, f"alert {alert_id} not found", {}

    content = (
        f"Правило: {alert.get('rule_name') or '—'}\n"
        f"Описание правила: {alert.get('rule_description') or '—'}\n"
        f"Критичность: {SEVERITY_RU.get(alert['severity'], alert['severity'])}\n"
        f"Актив: {alert.get('asset_name') or '—'}\n"
        f"Субъект: {alert.get('subject_ip') or alert.get('subject_user') or '—'}\n"
        f"Событий в основании: {alert.get('evidence_count')}\n"
        f"Комментарий: {alert.get('note') or '—'}\n"
    )

    res = _call(profile, DEFAULT_CLASSIFY_ALERT, content, max_tokens=150)
    result = {
        "text": res.text,
        "model": res.model,
        "http_status": res.http_status,
        "duration_ms": res.duration_ms,
        "tokens_prompt": res.tokens_prompt,
        "tokens_completion": res.tokens_completion,
    }
    if not res.ok:
        return False, res.error, result

    m = LABEL_RE.search(res.text or "")
    label = (m.group(1).lower() if m else "unknown")
    result["label"] = label
    result["rationale"] = (res.text or "").strip()

    # Записываем классификацию в сам alert как note
    with conn.cursor() as cur:
        cur.execute("""
            UPDATE alerts_alert
               SET note = COALESCE(NULLIF(note, ''), '') ||
                          CASE WHEN note = '' OR note IS NULL THEN '' ELSE E'\n\n' END ||
                          %s,
                   updated_at = NOW()
             WHERE id = %s
        """, [f"[ИИ-классификация: {label}]\n{result['rationale'][:500]}",
              alert_id])
    conn.commit()
    return True, "", result


# ---------- triage_suggest ----------

def process_triage_suggest(conn, job, profile):
    import psycopg2.extras

    payload = job["payload"] or {}
    object_type = job["object_type"]
    object_id = job["object_id"]

    content = ""
    if object_type == "incident":
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("""
                SELECT number, title, description, category, priority, status
                  FROM incidents_incident
                 WHERE id = %s AND organization_id = %s
            """, [object_id, job["organization_id"]])
            inc = cur.fetchone()
        if not inc:
            return False, f"incident {object_id} not found", {}
        content = (
            f"Инцидент: {inc['number']} — {inc['title']}\n"
            f"Приоритет: {inc['priority']}, статус: {inc['status']}\n"
            f"Категория: {inc.get('category') or '—'}\n\n"
            f"Описание:\n{inc.get('description') or '—'}\n"
        )
    elif object_type == "alert":
        alert = fetch_alert(conn, job["organization_id"], object_id)
        if not alert:
            return False, f"alert {object_id} not found", {}
        content = (
            f"Оповещение: {alert.get('rule_name') or '—'}\n"
            f"Критичность: {SEVERITY_RU.get(alert['severity'], alert['severity'])}\n"
            f"Актив: {alert.get('asset_name') or '—'}\n"
            f"Субъект: {alert.get('subject_ip') or alert.get('subject_user') or '—'}\n"
            f"Описание правила: {alert.get('rule_description') or '—'}\n"
        )
    else:
        return False, f"unsupported object_type={object_type}", {}

    res = _call(profile, DEFAULT_TRIAGE, content, max_tokens=500)
    result = {
        "text": res.text, "model": res.model,
        "http_status": res.http_status, "duration_ms": res.duration_ms,
        "tokens_prompt": res.tokens_prompt,
        "tokens_completion": res.tokens_completion,
    }
    if not res.ok:
        return False, res.error, result
    return True, "", result


# ---------- enrich_event ----------

def process_enrich_event(conn, job, profile):
    payload = job["payload"] or {}
    event_json = payload.get("event") or {}
    if not event_json:
        return False, "no event in payload", {}

    # Сокращаем событие: убираем длинные поля
    def _slim(obj, depth=0):
        if depth > 3: return "..."
        if isinstance(obj, dict):
            return {k: _slim(v, depth+1) for k, v in list(obj.items())[:30]}
        if isinstance(obj, list):
            return [_slim(x, depth+1) for x in obj[:10]]
        if isinstance(obj, str) and len(obj) > 500:
            return obj[:500] + "..."
        return obj

    content = "Событие (JSON):\n" + json.dumps(
        _slim(event_json), ensure_ascii=False, indent=2)[:3000]

    res = _call(profile, DEFAULT_ENRICH, content, max_tokens=300)
    result = {
        "text": res.text, "model": res.model,
        "http_status": res.http_status, "duration_ms": res.duration_ms,
        "tokens_prompt": res.tokens_prompt,
        "tokens_completion": res.tokens_completion,
    }
    if not res.ok:
        return False, res.error, result
    return True, "", result


# ---------- score_anomaly (минимально) ----------

SCORE_RE = re.compile(r"(\d+(?:[.,]\d+)?)")


def process_score_anomaly(conn, job, profile):
    payload = job["payload"] or {}
    content = payload.get("context") or json.dumps(payload, ensure_ascii=False)[:2000]

    res = _call(profile,
                "Ты оцениваешь аномальность события. "
                "Верни число от 0.0 до 1.0 и одно предложение обоснования.",
                content, max_tokens=120)
    result = {
        "text": res.text, "model": res.model,
        "http_status": res.http_status, "duration_ms": res.duration_ms,
        "tokens_prompt": res.tokens_prompt,
        "tokens_completion": res.tokens_completion,
    }
    if not res.ok:
        return False, res.error, result

    m = SCORE_RE.search(res.text or "")
    try:
        score = float((m.group(1) if m else "0").replace(",", "."))
    except ValueError:
        score = 0.0
    result["score"] = max(0.0, min(1.0, score))
    return True, "", result


# ---------- classify_event ----------

def process_classify_event(conn, job, profile):
    payload = job["payload"] or {}
    event_json = payload.get("event") or {}
    content = "Событие (JSON):\n" + json.dumps(
        event_json, ensure_ascii=False, indent=2)[:2000]
    res = _call(profile,
                "Классифицируй событие по категории: "
                "auth / network / web / endpoint / policy / system / other. "
                "Ответь одним словом.",
                content, max_tokens=50)
    result = {
        "text": (res.text or "").strip().lower(),
        "model": res.model,
        "http_status": res.http_status, "duration_ms": res.duration_ms,
        "tokens_prompt": res.tokens_prompt,
        "tokens_completion": res.tokens_completion,
    }
    return (res.ok, res.error, result)
