# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path

from .views import Health, HealthDeep

urlpatterns = [
    path("health/", Health.as_view()),
    path("health/deep/", HealthDeep.as_view()),
]
