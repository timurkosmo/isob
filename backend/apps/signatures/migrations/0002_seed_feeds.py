from django.db import migrations


FEEDS = [
    {
        "kind": "sigmahq_web",
        "name": "SigmaHQ - веб-атаки",
        "description": (
            "Открытый репозиторий правил обнаружения SigmaHQ. "
            "Загружаются правила из каталога rules/web - атаки на веб-приложения: "
            "сканирование, инъекции, обход авторизации, RCE через HTTP."
        ),
        "url": "https://github.com/SigmaHQ/sigma",
    },
    {
        "kind": "sigmahq_app",
        "name": "SigmaHQ - приложения",
        "description": (
            "Правила SigmaHQ из каталогов rules/application и rules/cloud. "
            "Покрывают типовые атаки на приложения, облачные сервисы, API."
        ),
        "url": "https://github.com/SigmaHQ/sigma",
    },
    {
        "kind": "modsec_crs",
        "name": "OWASP ModSecurity CRS",
        "description": (
            "OWASP ModSecurity Core Rule Set - набор правил WAF для защиты "
            "веб-приложений. Правила конвертируются в формат Sigma и "
            "адаптируются под работу коррелятора ИСОБ."
        ),
        "url": "https://github.com/coreruleset/coreruleset",
    },
]


def forward(apps, schema_editor):
    SignatureFeed = apps.get_model("signatures", "SignatureFeed")
    for f in FEEDS:
        SignatureFeed.objects.update_or_create(
            kind=f["kind"],
            defaults={"name": f["name"],
                      "description": f["description"],
                      "url": f["url"],
                      "enabled": True},
        )


def reverse(apps, schema_editor):
    SignatureFeed = apps.get_model("signatures", "SignatureFeed")
    SignatureFeed.objects.filter(kind__in=[f["kind"] for f in FEEDS]).delete()


class Migration(migrations.Migration):

    dependencies = [
        ("signatures", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(forward, reverse),
    ]
