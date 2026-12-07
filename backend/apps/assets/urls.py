# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

urlpatterns = [
    path("",                  views.asset_list,        name="list"),
    path("new/",              views.asset_create,      name="create"),
    path("bulk-status/",      views.asset_bulk_status, name="bulk_status"),
    path("<int:pk>/",         views.asset_detail,      name="detail"),
    path("<int:pk>/status/",  views.asset_set_status,  name="set_status"),
]
