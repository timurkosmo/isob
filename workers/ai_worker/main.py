# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""ai_worker: polling AIJob (queued) → вызов LLM → сохранение результата.

Пока реально обрабатывается только summarize_incident. Остальные типы
маркируются FAIL с сообщением «not implemented yet» — так видно в UI.
"""
import json
import logging
import os
import socket
import sys
import time
from datetime import datetime, timezone

try:
    import psycopg2
    import psycopg2.extras
except ImportError:
    print("psycopg2-binary не установлен", file=sys.stderr)
    sys.exit(1)

from crypto import decrypt_key
from client import chat

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [ai_worker] %(levelname)s %(message)s"
)
log = logging.getLogger("ai_worker")

DATABASE_URL = os.environ.get("DATABASE_URL",
                              "postgres://siem:siem@postgres:5432/siem")
POLL_INTERVAL = 3.0
WORKER_ID = os.environ.get("WORKER_ID") or f"ai-worker-{socket.gethostname()}"


DEFAULT_SYSTEM_SUMMARIZE = (
    "Ты аналитик центра мониторинга информационной безопасности (SOC). "
    "Готовишь краткую техническую сводку инцидента для руководителя смены. "
    "Пиши строго по-русски, деловым языком, без эмодзи. "
    "Структура ответа:\n"
    "1. Суть инцидента (1-2 предложения)\n"
    "2. Ключевые признаки (bullet-список)\n"
    "3. Затронутые активы\n"
    "4. Рекомендации по реагированию (bullet-список)\n"
    "5. Оценка уровня угрозы: низкий / средний / высокий / критический"
)


def connect_pg():
    for _ in range(30):
        try:
            c = psycopg2.connect(DATABASE_URL)
            c.autocommit = False
            return c
        except psycopg2.OperationalError as ex:
            log.warning("pg not ready: %s", ex)
            time.sleep(2)
    raise RuntimeError("Cannot connect to Postgres")


def pick_one(conn):
    """Выбирает одно queued-задание и переводит в run атомарно."""
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("""
            UPDATE ai_aijob
               SET status = 'run',
                   started_at = NOW(),
                   worker_id = %s,
                   updated_at = NOW()
             WHERE id = (
                SELECT id FROM ai_aijob
                 WHERE status = 'queued'
                 ORDER BY created_at
                 FOR UPDATE SKIP LOCKED
                 LIMIT 1
             )
             RETURNING id, organization_id, type, object_type, object_id,
                       payload, profile_id, created_at
        """, [WORKER_ID])
        row = cur.fetchone()
        conn.commit()
    return row


def load_profile(conn, profile_id):
    if not profile_id:
        return None
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("""
            SELECT pr.id, pr.model_name, pr.task_kind, pr.system_prompt,
                   pr.temperature, pr.max_tokens, pr.enabled,
                   pv.base_url, pv.api_key_encrypted, pv.extra_headers,
                   pv.timeout_s, pv.enabled AS provider_enabled
              FROM ai_aiprofile pr
              JOIN ai_aiprovider pv ON pv.id = pr.provider_id
             WHERE pr.id = %s
        """, [profile_id])
        return cur.fetchone()


def fetch_incident(conn, org_id, incident_id, alert_ids):
    with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute("""
            SELECT id, number, title, description, category,
                   status, priority
              FROM incidents_incident
             WHERE id = %s AND organization_id = %s
        """, [incident_id, org_id])
        inc = cur.fetchone()
        if not inc:
            return None, [], []

        cur.execute("""
            SELECT a.name
              FROM incidents_incident_assets ia
              JOIN assets_asset a ON a.id = ia.asset_id
             WHERE ia.incident_id = %s
             ORDER BY a.name
        """, [incident_id])
        assets = [r["name"] for r in cur.fetchall()]

        if alert_ids:
            cur.execute("""
                SELECT al.id, al.severity, al.subject_ip, al.subject_user,
                       al.created_at, r.name AS rule_name
                  FROM alerts_alert al
             LEFT JOIN rules_rule r ON r.id = al.rule_id
                 WHERE al.id = ANY(%s) AND al.organization_id = %s
                 ORDER BY al.created_at
            """, [list(alert_ids), org_id])
            alerts = cur.fetchall()
        else:
            alerts = []

    return inc, assets, alerts


SEVERITY_RU = {
    "critical": "Критичное",
    "high":     "Высокое",
    "medium":   "Среднее",
    "low":      "Низкое",
}
PRIORITY_RU = {
    "p1": "Критичный",
    "p2": "Высокий",
    "p3": "Средний",
    "p4": "Низкий",
}
STATUS_RU = {
    "analysis":  "Анализ",
    "contain":   "Сдерживание",
    "eradicate": "Устранение",
    "recover":   "Восстановление",
    "closed":    "Закрыт",
    "false":     "Ложный",
}


def build_summary_messages(profile, incident, assets, alerts):
    system = (profile.get("system_prompt") or "").strip() \
             or DEFAULT_SYSTEM_SUMMARIZE

    lines = []
    lines.append(f"Номер инцидента: {incident['number']}")
    lines.append(f"Название: {incident['title']}")
    lines.append(f"Приоритет: {PRIORITY_RU.get(incident['priority'], incident['priority'])}")
    lines.append(f"Статус: {STATUS_RU.get(incident['status'], incident['status'])}")
    if incident.get("category"):
        lines.append(f"Категория: {incident['category']}")
    if incident.get("description"):
        lines.append(f"\nОписание:\n{incident['description']}")

    if assets:
        lines.append(f"\nЗатронутые активы: {', '.join(assets)}")

    if alerts:
        lines.append(f"\nСвязанные оповещения ({len(alerts)}):")
        for a in alerts[:15]:
            subj = str(a.get("subject_ip") or a.get("subject_user") or "—")
            rule = a.get("rule_name") or "—"
            sev  = SEVERITY_RU.get(a.get("severity"), a.get("severity") or "")
            ts   = a["created_at"].strftime("%d.%m.%Y %H:%M") if a.get("created_at") else "—"
            lines.append(f"- [{sev}] {rule} · субъект {subj} · {ts}")
        if len(alerts) > 15:
            lines.append(f"... и ещё {len(alerts) - 15} оповещений")

    lines.append(f"\nТекущее время: "
                 f"{datetime.now(timezone.utc).strftime('%d.%m.%Y %H:%M')} UTC")

    return [
        {"role": "system", "content": system},
        {"role": "user",   "content": "\n".join(lines)},
    ]


def process_summarize_incident(conn, job):
    profile = load_profile(conn, job["profile_id"])
    if not profile:
        return False, "no profile linked", {}

    if not profile["enabled"] or not profile["provider_enabled"]:
        return False, "profile or provider disabled", {}

    payload = job["payload"] or {}
    incident_id = payload.get("incident_id")
    alert_ids = payload.get("alert_ids") or []

    incident, assets, alerts = fetch_incident(
        conn, job["organization_id"], incident_id, alert_ids)
    if not incident:
        return False, f"incident {incident_id} not found", {}

    messages = build_summary_messages(profile, incident, assets, alerts)

    api_key = decrypt_key(profile.get("api_key_encrypted") or "")
    extra_headers = profile.get("extra_headers") or {}

    res = chat(
        base_url=profile["base_url"],
        api_key=api_key,
        model=profile["model_name"],
        messages=messages,
        temperature=float(profile["temperature"]) if profile["temperature"] is not None else 0.2,
        max_tokens=int(profile["max_tokens"] or 1024),
        extra_headers=extra_headers if isinstance(extra_headers, dict) else {},
        timeout=int(profile["timeout_s"] or 60),
    )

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
    return True, "", result


def finish_job(conn, job_id, ok, error, result):
    tokens_prompt = int((result or {}).get("tokens_prompt") or 0)
    tokens_completion = int((result or {}).get("tokens_completion") or 0)
    with conn.cursor() as cur:
        cur.execute("""
            UPDATE ai_aijob
               SET status = %s,
                   result = %s::jsonb,
                   error = %s,
                   tokens_prompt = %s,
                   tokens_completion = %s,
                   finished_at = NOW(),
                   duration_ms = EXTRACT(EPOCH FROM (NOW() - started_at)) * 1000,
                   updated_at = NOW()
             WHERE id = %s
        """, ["done" if ok else "fail",
              json.dumps(result or {}, ensure_ascii=False),
              (error or "")[:4000],
              tokens_prompt, tokens_completion, job_id])
    conn.commit()


def process(conn, job):
    log.info("processing job #%d type=%s object=%s#%s",
             job["id"], job["type"], job["object_type"], job["object_id"])
    try:
        t = job["type"]
        if t == "summarize_incident":
            ok, err, result = process_summarize_incident(conn, job)
        else:
            # Задачи, нуждающиеся в профиле + универсальных обработчиках
            from tasks import (process_classify_alert, process_triage_suggest,
                                process_enrich_event, process_score_anomaly,
                                process_classify_event)
            profile = load_profile(conn, job["profile_id"])
            if not profile:
                ok, err, result = False, "no profile linked", {}
            elif not profile["enabled"] or not profile["provider_enabled"]:
                ok, err, result = False, "profile or provider disabled", {}
            else:
                handler = {
                    "classify_alert":  process_classify_alert,
                    "classify_event":  process_classify_event,
                    "triage_suggest":  process_triage_suggest,
                    "enrich_event":    process_enrich_event,
                    "score_anomaly":   process_score_anomaly,
                }.get(t)
                if handler is None:
                    ok, err, result = False, f"task type '{t}' not supported", {}
                else:
                    ok, err, result = handler(conn, job, profile)
    except Exception as ex:
        log.exception("job %d failed: %s", job["id"], ex)
        ok, err, result = False, str(ex)[:1000], {}

    finish_job(conn, job["id"], ok, err, result)
    log.info("finished job #%d ok=%s err=%s", job["id"], ok, err or "-")


def main():
    log.info("ai_worker starting; worker_id=%s", WORKER_ID)
    conn = connect_pg()
    while True:
        try:
            job = pick_one(conn)
        except Exception as ex:
            log.warning("pick failed: %s", ex)
            try: conn.close()
            except Exception: pass
            conn = connect_pg()
            time.sleep(POLL_INTERVAL); continue

        if job is None:
            time.sleep(POLL_INTERVAL)
            continue
        process(conn, job)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
