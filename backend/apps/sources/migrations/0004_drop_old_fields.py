from django.db import migrations


class Migration(migrations.Migration):

    dependencies = [
        ("sources", "0003_migrate_data"),
    ]

    operations = [
        migrations.AlterModelOptions(
            name="source",
            options={"ordering": ["name"]},
        ),
        migrations.RemoveField(model_name="source", name="asset"),
        migrations.RemoveField(model_name="source", name="eps"),
        migrations.RemoveField(model_name="source", name="last_event_at"),
        migrations.RemoveField(model_name="source", name="parse_error_rate"),
        migrations.RemoveField(model_name="source", name="state"),
        migrations.RemoveField(model_name="source", name="token"),
        migrations.RemoveField(model_name="source", name="transport"),
    ]
