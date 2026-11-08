from django.urls import path
from . import views

urlpatterns = [
    path("",          views.event_search, name="list"),
    path("<int:pk>/", views.event_detail, name="detail"),
]
