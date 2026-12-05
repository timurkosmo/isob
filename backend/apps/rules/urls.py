# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

urlpatterns = [
    path("export/", views.rules_export_list, name="export_list"),
    path("bulk/", views.rule_bulk_action, name="bulk"),
    path("",                        views.rule_list,            name="list"),
    path("new/",                    views.rule_create,          name="create"),
    path("new/advanced/",           views.rule_create_advanced, name="create_advanced"),
    path("new/wizard/<str:preset_id>/", views.rule_wizard,      name="wizard"),
    path("<int:pk>/",               views.rule_detail,          name="detail"),
    path("<int:pk>/edit/",          views.rule_edit,            name="edit"),
    path("<int:pk>/toggle/",        views.rule_toggle,          name="toggle"),
    path("<int:pk>/export/", views.rule_export_yaml, name="export"),
    path("<int:pk>/delete/",        views.rule_delete,          name="delete"),
]
