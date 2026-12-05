# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

urlpatterns = [
    path("",                        views.list_index,   name="list"),
    path("new/",                    views.list_create,  name="create"),
    path("<int:pk>/",               views.list_detail,  name="detail"),
    path("<int:pk>/edit/",          views.list_edit,    name="edit"),
    path("<int:pk>/delete/",        views.list_delete,  name="delete"),
    path("<int:pk>/entries/add/",   views.entry_add,    name="entry_add"),
    path("entries/<int:entry_id>/delete/", views.entry_delete, name="entry_delete"),
]
