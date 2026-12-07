# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import views

urlpatterns = [
    path("",          views.event_search, name="list"),
    path("<int:pk>/", views.event_detail, name="detail"),
    path("<int:pk>/ai/enrich/", views.event_ai_enrich, name="ai_enrich"),
]
