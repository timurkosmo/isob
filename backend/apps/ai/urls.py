# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

urlpatterns = [
    path("",                views.ai_overview,   name="list"),
    path("jobs/",           views.ai_jobs,       name="jobs"),
    path("jobs/<int:pk>/",  views.ai_job_detail, name="job_detail"),
    path("jobs/<int:pk>/status/", views.ai_job_status, name="job_status"),
    path("feedback/",       views.ai_feedback,   name="feedback"),

    path("providers/",                  views.providers_list,   name="providers"),
    path("providers/new/",              views.provider_create,  name="provider_create"),
    path("providers/<int:pk>/",         views.provider_edit,    name="provider_edit"),
    path("providers/<int:pk>/delete/",  views.provider_delete,  name="provider_delete"),

    path("profiles/",                   views.profiles_list,    name="profiles"),
    path("profiles/wizard/",            views.profiles_wizard,  name="profiles_wizard"),
    path("profiles/new/",               views.profile_create,   name="profile_create"),
    path("profiles/<int:pk>/",          views.profile_edit,     name="profile_edit"),
    path("profiles/<int:pk>/delete/",   views.profile_delete,   name="profile_delete"),

    path("bindings/",                   views.bindings_list,    name="bindings"),
    path("bindings/new/",               views.binding_create,   name="binding_create"),
    path("bindings/<int:pk>/toggle/",   views.binding_toggle,   name="binding_toggle"),
    path("bindings/<int:pk>/delete/",   views.binding_delete,   name="binding_delete"),
]
