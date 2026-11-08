from django.db import migrations


class Migration(migrations.Migration):
    initial = True
    dependencies = []
    operations = [
        migrations.RunSQL(
            sql=[
                """CREATE TABLE IF NOT EXISTS raw_events (
                    id BIGSERIAL PRIMARY KEY,
                    organization_id BIGINT NOT NULL,
                    asset_id BIGINT NULL,
                    source_id BIGINT NOT NULL,
                    ts TIMESTAMPTZ NOT NULL,
                    data JSONB NOT NULL
                )""",
                "CREATE INDEX IF NOT EXISTS idx_raw_events_org_ts ON raw_events (organization_id, ts DESC)",
                "CREATE INDEX IF NOT EXISTS idx_raw_events_asset ON raw_events (asset_id)",
                "CREATE INDEX IF NOT EXISTS idx_raw_events_source ON raw_events (source_id)",
            ],
            reverse_sql=["DROP TABLE IF EXISTS raw_events"],
        ),
    ]
