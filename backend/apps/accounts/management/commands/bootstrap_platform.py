# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

import getpass
import sys
from django.core.management.base import BaseCommand
from apps.accounts.models import User, Organization, Membership, Role


class Command(BaseCommand):
    help = "Создать первую организацию и администратора платформы"

    def add_arguments(self, parser):
        parser.add_argument("--org-slug", required=True)
        parser.add_argument("--org-name", required=True)
        parser.add_argument("--admin-username", required=True)
        parser.add_argument("--admin-email", required=True)
        parser.add_argument("--admin-password", default=None,
                            help="Не передавайте в проде через аргументы")

    def handle(self, *args, **o):
        org, _ = Organization.objects.get_or_create(
            slug=o["org_slug"], defaults={"name": o["org_name"]})
        from apps.sources.builtin import ensure_builtin_sources
        ensure_builtin_sources(org)
        password = o["admin_password"]
        if not password:
            password = getpass.getpass("Пароль администратора: ")
            if password != getpass.getpass("Повторите: "):
                self.stderr.write("Пароли не совпадают"); sys.exit(1)
        user, created = User.objects.get_or_create(
            username=o["admin_username"],
            defaults={"email": o["admin_email"], "is_staff": True,
                      "is_superuser": True, "is_platform_staff": True})
        user.set_password(password)
        user.is_platform_staff = True
        user.is_superuser = True
        user.is_staff = True
        user.save()
        Membership.objects.get_or_create(
            user=user, organization=org, defaults={"role": Role.OWNER})
        self.stdout.write(self.style.SUCCESS(
            f"Готово: организация {org.slug}, пользователь {user.username}"))
