from django.urls import path
from . import views

app_name = "ingest"

urlpatterns = [
    path("events/", views.ingest_events, name="events"),
    path("nginx/",  views.ingest_nginx,  name="nginx"),
    path("ping/",   views.ping,          name="ping"),
]
