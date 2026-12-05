from django.urls import path
from . import views


urlpatterns = [
    path("", views.dashboard, name="dashboard"),
    path("robots.txt", views.RobotsView.as_view(), name="robots"),
    path("about/", views.about, name="about"),
    path("search/", views.quick_search, name="quick_search"),
]
