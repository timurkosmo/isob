# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

urlpatterns = [
    path("",              views.integration_list,   name="list"),
    path("new/",          views.integration_create, name="create"),
    path("<int:pk>/",     views.integration_detail, name="detail"),
    path("<int:pk>/edit/",   views.integration_edit,   name="edit"),
    path("<int:pk>/toggle/", views.integration_toggle, name="toggle"),
    path("<int:pk>/rotate/", views.integration_rotate, name="rotate"),
    path("<int:pk>/delete/", views.integration_delete, name="delete"),
]
