from django.urls import path
from . import views

urlpatterns = [
    path("",                  views.report_list,     name="list"),
    path("new/",              views.report_create,   name="create"),
    path("<int:pk>/",         views.report_detail,   name="detail"),
    path("<int:pk>/download/",views.report_download, name="download"),
    path("<int:pk>/delete/",  views.report_delete,   name="delete"),
]
