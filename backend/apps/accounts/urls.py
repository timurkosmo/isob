# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

urlpatterns = [
    path("switch/",  views.switch_organization, name="switch_organization"),
    path("profile/", views.profile, name="profile"),
    path("tokens/",  views.tokens,  name="tokens"),

    # Управление организациями (только для платформенных админов)
    path("users/<int:pk>/activity/", views.user_activity, name="user_activity"),
    path("organizations/",                  views.org_list,    name="org_list"),
    path("users/<int:pk>/activity/", views.user_activity, name="user_activity"),
    path("organizations/new/",              views.org_create,  name="org_create"),
    path("users/<int:pk>/activity/", views.user_activity, name="user_activity"),
    path("organizations/<int:pk>/",         views.org_detail,  name="org_detail"),
    path("users/<int:pk>/activity/", views.user_activity, name="user_activity"),
    path("organizations/<int:pk>/members/", views.org_members, name="org_members"),
]
