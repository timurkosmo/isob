from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        ("accounts", "0001_initial"),
        ("assets",   "0001_initial"),
        ("sources",  "0002_add_catalog_fields"),
    ]

    operations = [
        migrations.CreateModel(
            name="Integration",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("name", models.CharField(max_length=200)),
                ("transport", models.CharField(
                    choices=[("http_ingest","HTTP ingest"),("syslog","Syslog"),
                             ("agent","Агент"),("file","Файл")],
                    default="http_ingest", max_length=20)),
                ("token", models.CharField(blank=True, max_length=64)),
                ("state", models.CharField(
                    choices=[("ok","В порядке"),("delay","Задержка"),
                             ("no_data","Нет данных"),("error","Ошибки разбора")],
                    default="ok", max_length=10)),
                ("last_event_at", models.DateTimeField(blank=True, null=True)),
                ("eps", models.FloatField(default=0)),
                ("parse_error_rate", models.FloatField(default=0)),
                ("enabled", models.BooleanField(default=True)),
                ("asset", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE,
                    related_name="integrations", to="assets.asset")),
                ("organization", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE,
                    related_name="+", to="accounts.organization")),
                ("source", models.ForeignKey(on_delete=django.db.models.deletion.PROTECT,
                    related_name="integrations", to="sources.source")),
            ],
            options={
                "ordering": ["name"],
                "unique_together": {("organization", "name")},
            },
        ),
    ]
