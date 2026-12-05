# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

urlpatterns = [
    path("",                  views.admin_home,          name="home"),
    path("audit/",            views.audit_log,           name="audit"),
    path("audit/export/", views.audit_export_csv, name="audit_export"),
    path("system/",           views.system_status,       name="system"),
    path("licenses/",         views.licenses,            name="licenses"),

    path("notifications/",                  views.notifications_list,   name="notifications"),
    path("notifications/new/",              views.notifications_create, name="notifications_create"),
    path("notifications/<int:pk>/",         views.notifications_edit,   name="notifications_edit"),
    path("notifications/<int:pk>/toggle/",  views.notifications_toggle, name="notifications_toggle"),
    path("notifications/<int:pk>/delete/",  views.notifications_delete, name="notifications_delete"),

    path("notifications/logs/",             views.notifications_logs,       name="notifications_logs"),
    path("notifications/logs/<int:pk>/",    views.notifications_log_detail, name="notifications_log_detail"),
]
