# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Фасад к хранилищу событий.

Все методы работают со списком organization_ids. Это нужно, чтобы
обслуживать режим «Все компании» и персональные scope одинаково.
"""
import json
from datetime import timedelta
from django.db import connection
from django.utils import timezone


class EventStore:

    # -------- запись --------
    def write_batch(self, events):
        if not events:
            return
        with connection.cursor() as cur:
            cur.executemany(
                """INSERT INTO raw_events
                   (organization_id, asset_id, source_id, ts, data)
                   VALUES (%s, %s, %s, %s, %s::jsonb)""",
                [(e["organization_id"], e.get("asset_id"), e["source_id"],
                  e["@timestamp"], json.dumps(e))
                 for e in events])

    # -------- аналитика --------
    def eps_series(self, organization_ids, since, until, bucket="5m"):
        if not organization_ids:
            return []
        bucket_sql = {"1m": "minute", "5m": "minute", "1h": "hour"}[bucket]
        with connection.cursor() as cur:
            cur.execute(f"""
                SELECT date_trunc('{bucket_sql}', ts) AS b, count(*) AS n
                FROM raw_events
                WHERE organization_id = ANY(%s) AND ts BETWEEN %s AND %s
                GROUP BY b ORDER BY b
            """, [list(organization_ids), since, until])
            return [{"t": r[0].isoformat(), "n": r[1]} for r in cur.fetchall()]

    # -------- поиск --------
    def search(self, organization_ids, filters, limit=200, offset=0):
        if not organization_ids:
            return [], 0
        where, params = self._build_where(organization_ids, filters)
        rows_sql = (f"SELECT id, ts, organization_id, asset_id, source_id, data "
                    f"FROM raw_events WHERE {where} "
                    f"ORDER BY ts DESC, id DESC LIMIT %s OFFSET %s")
        count_sql = f"SELECT count(*) FROM raw_events WHERE {where}"

        with connection.cursor() as cur:
            cur.execute(rows_sql, params + [limit, offset])
            rows = cur.fetchall()
            cur.execute(count_sql, params)
            total = cur.fetchone()[0]

        return [self._row_to_dict(r) for r in rows], total

    def histogram(self, organization_ids, filters, buckets=48):
        if not organization_ids:
            return []
        where, params = self._build_where(organization_ids, filters)
        since = filters.get("since") or (timezone.now() - timedelta(hours=24))
        until = filters.get("until") or timezone.now()
        bucket_seconds = max(60, int((until - since).total_seconds() / buckets))
        sql = (f"SELECT to_timestamp(floor(extract(epoch FROM ts) / %s) * %s) AS b, "
               f"count(*) AS n FROM raw_events WHERE {where} "
               f"GROUP BY b ORDER BY b")
        with connection.cursor() as cur:
            cur.execute(sql, [bucket_seconds, bucket_seconds, *params])
            return [{"t": r[0].isoformat(), "n": r[1]} for r in cur.fetchall()]

    def get(self, organization_ids, event_id):
        if not organization_ids:
            return None
        with connection.cursor() as cur:
            cur.execute("""
                SELECT id, ts, organization_id, asset_id, source_id, data
                FROM raw_events
                WHERE organization_id = ANY(%s) AND id = %s
            """, [list(organization_ids), event_id])
            row = cur.fetchone()
            return self._row_to_dict(row) if row else None

    def facets(self, organization_ids, filters):
        if not organization_ids:
            return {}
        where, params = self._build_where(organization_ids, filters)
        result = {}
        for label, path_sql in [
            ("status",  "data->'http'->'response'->>'status_code'"),
            ("method",  "data->'http'->'request'->>'method'"),
            ("country", "data->'source'->'geo'->>'country_iso_code'"),
            ("path",    "data->'url'->>'path'"),
        ]:
            sql = (f"SELECT {path_sql} AS val, count(*) AS n "
                   f"FROM raw_events WHERE {where} AND {path_sql} IS NOT NULL "
                   f"GROUP BY val ORDER BY n DESC LIMIT 10")
            with connection.cursor() as cur:
                cur.execute(sql, params)
                result[label] = [{"value": r[0], "count": r[1]} for r in cur.fetchall()]
        return result

    # -------- внутреннее --------
    def _build_where(self, organization_ids, filters):
        where = ["organization_id = ANY(%s)"]
        params = [list(organization_ids)]

        if filters.get("since"):
            where.append("ts >= %s"); params.append(filters["since"])
        if filters.get("until"):
            where.append("ts <= %s"); params.append(filters["until"])
        if filters.get("asset_id"):
            where.append("asset_id = %s"); params.append(int(filters["asset_id"]))
        if filters.get("source_id"):
            where.append("source_id = %s"); params.append(int(filters["source_id"]))
        def _as_list(v):
            if v is None: return []
            return v if isinstance(v, (list, tuple)) else [v]

        m = _as_list(filters.get("method"))
        if m:
            where.append("data->'http'->'request'->>'method' = ANY(%s)")
            params.append(list(m))
        s = [str(x) for x in _as_list(filters.get("status"))]
        if s:
            where.append("data->'http'->'response'->>'status_code' = ANY(%s)")
            params.append(s)
        if filters.get("ip"):
            where.append("data->'source'->>'ip' = %s"); params.append(filters["ip"])
        c = _as_list(filters.get("country"))
        if c:
            where.append("data->'source'->'geo'->>'country_iso_code' = ANY(%s)")
            params.append(list(c))
        if filters.get("path"):
            where.append("data->'url'->>'path' ILIKE %s")
            params.append(f"%{filters['path']}%")
        if filters.get("user"):
            where.append("data->'user'->>'name' = %s"); params.append(filters["user"])
        o = _as_list(filters.get("outcome"))
        if o:
            where.append("data->'event'->>'outcome' = ANY(%s)")
            params.append(list(o))
        if filters.get("q"):
            where.append("data::text ILIKE %s"); params.append(f"%{filters['q']}%")
        return " AND ".join(where), params

    @staticmethod
    def _row_to_dict(row):
        if not row:
            return None
        id_, ts, org_id, asset_id, source_id, data = row
        if isinstance(data, str):
            data = json.loads(data)
        return {"id": id_, "ts": ts, "organization_id": org_id,
                "asset_id": asset_id, "source_id": source_id, "data": data}
