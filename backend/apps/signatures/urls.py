# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

urlpatterns = [
    path("",                        views.feeds_list,    name="feeds"),
    path("imports/",                views.imports_list,  name="imports"),
    path("imports/<int:pk>/",       views.import_detail, name="import_detail"),
    path("feeds/<int:pk>/import/",  views.feed_import,   name="feed_import"),
    path("library/",                views.library_list,  name="library"),
    path("library/add/",            views.library_add,   name="library_add"),
]
