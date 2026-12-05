# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework.permissions import AllowAny


class Health(APIView):
    permission_classes = [AllowAny]
    def get(self, request):
        return Response({"status": "ok"})


urlpatterns = [
    path("health/", Health.as_view()),
]
