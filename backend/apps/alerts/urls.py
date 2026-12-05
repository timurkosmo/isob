# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

urlpatterns = [
    path("",                        views.alert_list,        name="list"),
    path("export/", views.alerts_export_csv, name="export"),
    path("notifications/",          views.notifications_logs, name="notifications_logs"),
    path("notifications/<int:pk>/", views.notifications_log_detail, name="notifications_log_detail"),
    path("<int:pk>/",               views.alert_detail,      name="detail"),
    path("<int:pk>/ai/classify/", views.alert_ai_classify, name="ai_classify"),
    path("<int:pk>/ai/triage/",   views.alert_ai_triage,   name="ai_triage"),
    path("<int:pk>/status/",        views.alert_set_status,  name="set_status"),
]
