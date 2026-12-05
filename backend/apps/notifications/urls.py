# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.urls import path
from . import receiver

app_name = "notifications"

urlpatterns = [
    # Эхо-приёмник для тестирования: принимает любой POST, логирует, отвечает 200
    path("echo/", receiver.echo, name="echo"),

    # Можно добавить именованные приёмники для конкретных интеграций позже
    # path("max/<slug:channel_key>/", receiver.max_bot, name="max_bot"),
]
