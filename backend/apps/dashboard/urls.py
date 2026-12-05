# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

from django.urls import path as _p

urlpatterns = [
    _p('robots.txt', views.RobotsView.as_view(), name='robots'),
    path("", views.dashboard, name="dashboard"),
]
