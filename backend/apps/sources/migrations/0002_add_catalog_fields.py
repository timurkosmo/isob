from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("sources", "0001_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="source",
            name="description",
            field=models.TextField(blank=True,
                help_text="Для чего этот источник, какие поля ожидаются"),
        ),
        migrations.AddField(
            model_name="source",
            name="is_builtin",
            field=models.BooleanField(default=False,
                help_text="Встроенный источник, нельзя удалить"),
        ),
        migrations.AddField(
            model_name="source",
            name="parser",
            field=models.CharField(default="auto", max_length=50,
                help_text="Какой парсер применять: auto, nginx_combined, json, none"),
        ),
        migrations.AddField(
            model_name="source",
            name="sample_payload",
            field=models.TextField(blank=True,
                help_text="Пример сообщения, которое принимает источник"),
        ),
        migrations.AlterField(
            model_name="source",
            name="kind",
            field=models.CharField(max_length=30,
                choices=[("nginx_access","nginx access"),
                         ("nginx_error","nginx error"),
                         ("app_json","Приложение (JSON)"),
                         ("auth_service","Сервис аутентификации"),
                         ("waf_modsecurity","WAF ModSecurity"),
                         ("syslog","Syslog"),
                         ("docker","Docker"),
                         ("custom","Произвольный JSON")]),
        ),
        migrations.AlterField(
            model_name="source",
            name="name",
            field=models.CharField(max_length=200,
                help_text="Отображаемое имя источника"),
        ),
    ]
