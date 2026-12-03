from django.urls import path
from . import views

urlpatterns = [
    path("",                        views.feeds_list,    name="feeds"),
    path("imports/",                views.imports_list,  name="imports"),
    path("imports/<int:pk>/",       views.import_detail, name="import_detail"),
    path("feeds/<int:pk>/import/",  views.feed_import,   name="feed_import"),
]
