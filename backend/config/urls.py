# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

from django.contrib import admin
from django.contrib.auth.decorators import login_required
from django.contrib.auth.views import LoginView, LogoutView
from django.urls import path, include
from drf_spectacular.views import (SpectacularAPIView,
                                   SpectacularSwaggerView,
                                   SpectacularRedocView)

urlpatterns = [
    path("admin/", admin.site.urls),
    path("login/",  LoginView.as_view(template_name="accounts/login.html"),  name="login"),
    path("logout/", LogoutView.as_view(), name="logout"),

    path("", include("apps.dashboard.urls")),
    path("accounts/",  include(("apps.accounts.urls", "accounts"),  namespace="accounts")),
    path("assets/",    include(("apps.assets.urls",   "assets"),    namespace="assets")),
    path("sources/",       include(("apps.sources.urls",       "sources"),       namespace="sources")),
    path("integrations/",  include(("apps.integrations.urls",  "integrations"),  namespace="integrations")),
    path("events/",    include(("apps.events.urls",   "events"),    namespace="events")),
    path("alerts/",    include(("apps.alerts.urls",   "alerts"),    namespace="alerts")),
    path("incidents/", include(("apps.incidents.urls","incidents"), namespace="incidents")),
    path("rules/",     include(("apps.rules.urls",    "rules"),     namespace="rules")),
    path("signatures/", include(("apps.signatures.urls", "signatures"), namespace="signatures")),
    path("lists/",     include(("apps.lists.urls",    "lists"),     namespace="lists")),
    path("ai/",        include(("apps.ai.urls",       "ai"),        namespace="ai")),
    path("reports/",   include(("apps.reports.urls",  "reports"),   namespace="reports")),
    path("admin-panel/", include(("apps.audit.urls",  "admin_panel"), namespace="admin_panel")),

    path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
    path("api/docs/",   login_required(SpectacularSwaggerView.as_view(url_name="schema")), name="api_docs"),
    path("api/redoc/",  login_required(SpectacularRedocView.as_view(url_name="schema")), name="api_redoc"),
    path("api/v1/",     include("apps.api.urls")),
    path("ingest/",    include(("apps.ingest.urls", "ingest"), namespace="ingest")),
    path("webhooks/", include(("apps.notifications.urls", "notifications"), namespace="notifications")),
]
