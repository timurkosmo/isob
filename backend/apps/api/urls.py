# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path

from .readonly import AlertDetail, AlertList, IncidentDetail, IncidentList
from .views import Health, HealthDeep

urlpatterns = [
    path("health/",             Health.as_view()),
    path("health/deep/",        HealthDeep.as_view()),
    path("alerts/",             AlertList.as_view(),      name="api_alerts"),
    path("alerts/<int:pk>/",    AlertDetail.as_view(),    name="api_alert"),
    path("incidents/",          IncidentList.as_view(),   name="api_incidents"),
    path("incidents/<int:pk>/", IncidentDetail.as_view(), name="api_incident"),
]
