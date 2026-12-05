# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Создать несколько демо-отчётов, чтобы раздел «Отчёты» был живой."""
import random
from datetime import timedelta
from django.core.files.base import ContentFile
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from apps.accounts.models import Organization, User
from apps.reports.models import Report
from apps.reports.generators import generate


class Command(BaseCommand):
    help = "Нагенерировать несколько готовых отчётов разных шаблонов"

    def add_arguments(self, parser):
        parser.add_argument("--org", required=True)
        parser.add_argument("--count-per-template", type=int, default=2)
        parser.add_argument("--seed", type=int, default=None)

    def handle(self, *args, **o):
        if o["seed"] is not None:
            random.seed(o["seed"])
        try:
            org = Organization.objects.get(slug=o["org"])
        except Organization.DoesNotExist:
            raise CommandError(f"Организация {o['org']} не найдена")

        author = User.objects.filter(is_platform_staff=True).first() \
                 or User.objects.first()

        now = timezone.now()
        created = 0
        for tpl in ["incidents","detection","sources","asset","ai"]:
            for _ in range(o["count_per_template"]):
                days = random.choice([1, 3, 7, 14, 30])
                r = Report.objects.create(
                    organization=org,
                    template=tpl,
                    period_from=now - timedelta(days=days),
                    period_to=now,
                    status=Report.Status.RUN,
                    author=author,
                )
                try:
                    filename, data = generate(r)
                    r.file.save(filename, ContentFile(data), save=False)
                    r.status = Report.Status.DONE
                    r.finished_at = now - timedelta(minutes=random.randint(1, 60))
                    r.created_at = r.finished_at - timedelta(seconds=random.randint(1, 30))
                    r.save()
                    created += 1
                except Exception as ex:
                    r.status = Report.Status.FAIL
                    r.error = str(ex)[:500]
                    r.finished_at = now
                    r.save()

        self.stdout.write(self.style.SUCCESS(
            f"Готово: org={org.slug} reports={created}"))
