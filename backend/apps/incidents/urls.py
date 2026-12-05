# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

urlpatterns = [
    path("export/",  views.incidents_export,  name="export"),
    path("",                    views.incidents_list,    name="list"),
    path("<int:pk>/",           views.incident_detail,   name="detail"),
    path("<int:pk>/print/",     views.incident_print,    name="print"),
    path("<int:pk>/edit/",      views.incident_edit,     name="edit"),
    path("<int:pk>/status/",    views.incident_status,   name="status"),
    path("<int:pk>/assign/",    views.incident_assign,   name="assign"),
    path("<int:pk>/priority/",  views.incident_priority, name="priority"),
    path("<int:pk>/comment/",   views.incident_comment,  name="comment"),
    path("<int:pk>/link-alert/",   views.incident_link_alert,   name="link_alert"),
    path("<int:pk>/unlink-alert/", views.incident_unlink_alert, name="unlink_alert"),
    path("<int:pk>/close/",     views.incident_close,    name="close"),
    path("<int:pk>/reopen/",    views.incident_reopen,   name="reopen"),
    path("<int:pk>/ai-summary/", views.incident_ai_summary, name="ai_summary"),
    path("<int:pk>/ai-triage/",  views.incident_ai_triage,  name="ai_triage"),

    # Создание инцидента из оповещения
    path("create-from-alert/<int:alert_pk>/",
         views.incident_create_from_alert, name="create_from_alert"),
]
