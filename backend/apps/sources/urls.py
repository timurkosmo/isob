from django.urls import path
from . import views

urlpatterns = [
    path("",              views.source_list,   name="list"),
    path("new/",          views.source_create, name="create"),
    path("<int:pk>/",     views.source_detail, name="detail"),
    path("<int:pk>/edit/",   views.source_edit,   name="edit"),
    path("<int:pk>/delete/", views.source_delete, name="delete"),
]
