# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.apps import AppConfig


class AccountsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.accounts"

    def ready(self):
        from siem_core.verbose_ru import apply
        apply()   # русские названия в /admin/
        from django.contrib import admin
        from django.contrib.auth.decorators import user_passes_test

        # Доступ в админку только платформенным сотрудникам
        admin.site.login = user_passes_test(
            lambda u: u.is_active and u.is_platform_staff,
            login_url="/login/",
        )(admin.site.login)
