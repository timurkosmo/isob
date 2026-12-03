from django.db import migrations, models
import django.db.models.deletion
from django.conf import settings


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        ("accounts", "0003_membership_asset_group_ids_and_more"),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name="SignatureFeed",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True,
                                           serialize=False)),
                ("kind", models.CharField(max_length=30, unique=True,
                    choices=[("sigmahq_web","SigmaHQ - веб-атаки"),
                             ("sigmahq_app","SigmaHQ - приложения"),
                             ("modsec_crs","OWASP ModSecurity CRS")])),
                ("name", models.CharField(max_length=200)),
                ("description", models.TextField(blank=True)),
                ("url", models.URLField(blank=True)),
                ("enabled", models.BooleanField(default=True)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
            ],
            options={"ordering": ["name"]},
        ),
        migrations.CreateModel(
            name="SignatureImport",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True,
                                           serialize=False)),
                ("created_at", models.DateTimeField(auto_now_add=True)),
                ("updated_at", models.DateTimeField(auto_now=True)),
                ("status", models.CharField(max_length=10, default="run",
                    choices=[("run","Выполняется"),
                             ("done","Завершено"),
                             ("fail","Ошибка")])),
                ("rules_added", models.PositiveIntegerField(default=0)),
                ("rules_updated", models.PositiveIntegerField(default=0)),
                ("rules_skipped", models.PositiveIntegerField(default=0)),
                ("rules_total", models.PositiveIntegerField(default=0)),
                ("error", models.TextField(blank=True)),
                ("log", models.TextField(blank=True)),
                ("started_at", models.DateTimeField(auto_now_add=True)),
                ("finished_at", models.DateTimeField(blank=True, null=True)),
                ("duration_ms", models.PositiveIntegerField(default=0)),
                ("author", models.ForeignKey(blank=True, null=True,
                    on_delete=django.db.models.deletion.SET_NULL,
                    to=settings.AUTH_USER_MODEL)),
                ("feed", models.ForeignKey(
                    on_delete=django.db.models.deletion.CASCADE,
                    related_name="imports", to="signatures.signaturefeed")),
                ("organization", models.ForeignKey(
                    on_delete=django.db.models.deletion.CASCADE,
                    related_name="+", to="accounts.organization")),
            ],
            options={
                "ordering": ["-started_at"],
                "indexes": [models.Index(fields=["organization","-started_at"],
                            name="signatures__organiz_ac8e25_idx")],
            },
        ),
    ]
