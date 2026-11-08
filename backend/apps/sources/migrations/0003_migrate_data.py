from django.db import migrations


BUILTIN = {
    "nginx_access":    ("nginx access",          "Access-логи nginx (combined).", "nginx_combined"),
    "nginx_error":     ("nginx error",           "Error-логи nginx.",             "none"),
    "app_json":        ("Приложение (JSON)",     "Логи приложений в JSON по ECS.", "json"),
    "auth_service":    ("Сервис аутентификации", "События входа SSO/LDAP.",       "json"),
    "waf_modsecurity": ("WAF ModSecurity",       "Логи WAF ModSecurity / CRS.",   "json"),
    "syslog":          ("Syslog",                "Системный журнал RFC 5424.",    "none"),
    "docker":          ("Docker",                "Логи контейнеров Docker.",      "json"),
}


def forward(apps, schema_editor):
    import datetime
    from django.db import connection
    cur = connection.cursor()

    # Шаг 0. Снимем NOT NULL с устаревших колонок, чтобы можно было INSERT без них.
    # Колонки удалит следующая миграция 0004.
    for col in ("transport", "token", "state", "eps", "parse_error_rate"):
        try:
            cur.execute(f'ALTER TABLE sources_source ALTER COLUMN "{col}" DROP NOT NULL')
        except Exception as ex:
            print(f"  [migrate_data] ALTER {col}: {ex}")

    # Шаг 1. Снимем снимок старых записей
    cur.execute("""
        SELECT id, organization_id, name, kind, transport, asset_id,
               token, state, last_event_at, eps, parse_error_rate, enabled
        FROM sources_source
        ORDER BY id
    """)
    old_rows = cur.fetchall()
    print(f"\n  [migrate_data] старых Source: {len(old_rows)}")

    cur.execute("SELECT id FROM accounts_organization")
    org_ids = [r[0] for r in cur.fetchall()]
    now = datetime.datetime.now(datetime.timezone.utc)
    org_kind_to_src = {}

    for org_id in org_ids:
        for kind, (name, desc, parser) in BUILTIN.items():
            cur.execute("""
                SELECT id FROM sources_source
                WHERE organization_id = %s AND kind = %s AND asset_id IS NULL
                LIMIT 1
            """, [org_id, kind])
            row = cur.fetchone()
            if row:
                cur.execute("""
                    UPDATE sources_source
                       SET is_builtin = TRUE,
                           description = CASE WHEN description = '' THEN %s ELSE description END,
                           parser = CASE WHEN parser = 'auto' OR parser = '' THEN %s ELSE parser END
                     WHERE id = %s
                """, [desc, parser, row[0]])
                org_kind_to_src[(org_id, kind)] = row[0]
            else:
                candidate = name
                n = 1
                while True:
                    cur.execute("SELECT 1 FROM sources_source WHERE organization_id=%s AND name=%s",
                                [org_id, candidate])
                    if cur.fetchone() is None:
                        break
                    n += 1
                    candidate = f"{name} ({n})"
                cur.execute("""
                    INSERT INTO sources_source
                      (organization_id, name, kind, enabled,
                       description, is_builtin, parser, sample_payload,
                       created_at, updated_at)
                    VALUES (%s,%s,%s,TRUE,%s,TRUE,%s,'',%s,%s)
                    RETURNING id
                """, [org_id, candidate, kind, desc, parser, now, now])
                org_kind_to_src[(org_id, kind)] = cur.fetchone()[0]

        # custom
        cur.execute("SELECT id FROM sources_source WHERE organization_id=%s AND kind='custom' LIMIT 1",
                    [org_id])
        row = cur.fetchone()
        if row:
            org_kind_to_src[(org_id, "custom")] = row[0]
        else:
            candidate = "Произвольный источник"
            n = 1
            while True:
                cur.execute("SELECT 1 FROM sources_source WHERE organization_id=%s AND name=%s",
                            [org_id, candidate])
                if cur.fetchone() is None:
                    break
                n += 1
                candidate = f"Произвольный источник ({n})"
            cur.execute("""
                INSERT INTO sources_source
                    (organization_id, name, kind, enabled,
                     description, is_builtin, parser, sample_payload,
                     created_at, updated_at)
                VALUES (%s,%s,'custom',TRUE,'',TRUE,'none','',%s,%s)
                RETURNING id
            """, [org_id, candidate, now, now])
            org_kind_to_src[(org_id, "custom")] = cur.fetchone()[0]

    print(f"  [migrate_data] встроенных Source: {len(org_kind_to_src)}")

    migrated = 0
    for (sid, org_id, name, kind, transport, asset_id, token,
         state, last_event_at, eps, parse_error_rate, enabled) in old_rows:
        if asset_id is None:
            continue
        src_id = org_kind_to_src.get((org_id, kind)) or org_kind_to_src.get((org_id, "custom"))
        if not src_id:
            continue
        cur.execute("""
            SELECT id FROM integrations_integration
             WHERE organization_id=%s AND name=%s
        """, [org_id, name])
        if cur.fetchone():
            continue
        cur.execute("""
            INSERT INTO integrations_integration
                (organization_id, name, asset_id, source_id, transport,
                 token, state, last_event_at, eps, parse_error_rate, enabled,
                 created_at, updated_at)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
        """, [org_id, name or f"{kind}-{sid}", asset_id, src_id,
              transport or "http_ingest", token or "", state or "ok",
              last_event_at, eps or 0, parse_error_rate or 0,
              bool(enabled), now, now])
        migrated += 1

    print(f"  [migrate_data] перенесено в Integration: {migrated}")

    cur.execute("DELETE FROM sources_source WHERE asset_id IS NOT NULL")
    print(f"  [migrate_data] удалено старых Source: {cur.rowcount}")


def reverse(apps, schema_editor):
    raise RuntimeError("Reverse not supported")


class Migration(migrations.Migration):

    dependencies = [
        ("sources", "0002_add_catalog_fields"),
        ("integrations", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(forward, reverse),
    ]
