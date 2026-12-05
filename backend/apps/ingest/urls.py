# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

app_name = "ingest"

urlpatterns = [
    path("events/", views.ingest_events, name="events"),
    path("nginx/",  views.ingest_nginx,  name="nginx"),
    path("ping/",   views.ping,          name="ping"),
]
