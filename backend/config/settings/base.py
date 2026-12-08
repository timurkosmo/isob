# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

import os
from pathlib import Path
import dj_database_url

BASE_DIR = Path(__file__).resolve().parent.parent.parent
SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "insecure-dev-key")
DEBUG = os.environ.get("DJANGO_DEBUG", "0") == "1"
ALLOWED_HOSTS = [h.strip() for h in os.environ.get("ALLOWED_HOSTS", "*").split(",")]

INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    "rest_framework",
    "drf_spectacular",
    "apps.accounts",
    "apps.tenancy",
    "apps.assets",
    "apps.sources",
    "apps.integrations",
    "apps.events",
    "apps.rules",
    "apps.alerts",
    "apps.incidents",
    "apps.lists",
    "apps.ai",
    "apps.reports",
    "apps.audit.apps.AuditConfig",
    "apps.notifications",
    "apps.dashboard",
    "apps.api",
    "apps.ingest",
    "apps.signatures",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
    "apps.tenancy.middleware.CurrentOrganizationMiddleware",
    "apps.accounts.throttle.LoginRateLimitMiddleware",
    "siem_core.middleware.SecurityHeadersMiddleware",
]

ROOT_URLCONF = "config.urls"
WSGI_APPLICATION = "config.wsgi.application"

TEMPLATES = [{
    "BACKEND": "django.template.backends.django.DjangoTemplates",
    "DIRS": [BASE_DIR / "templates"],
    "APP_DIRS": True,
    "OPTIONS": {
        "context_processors": [
            "django.template.context_processors.request",
            "django.contrib.auth.context_processors.auth",
            "django.contrib.messages.context_processors.messages",
            "apps.tenancy.context_processors.organization_context",
            "apps.dashboard.context_processors.branding",
            "apps.dashboard.menu_counters.menu_counters",
            "apps.dashboard.menu_counters.topbar_alerts",
        ],
    },
}]

DATABASES = {
    "default": dj_database_url.config(
        default=os.environ.get("DATABASE_URL",
                               "postgres://siem:siem@postgres:5432/siem"),
        conn_max_age=60),
}

AUTH_USER_MODEL = "accounts.User"
LOGIN_URL = "/login/"
LOGIN_REDIRECT_URL = "/"
LOGOUT_REDIRECT_URL = "/login/"

REST_FRAMEWORK = {
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.SessionAuthentication",
        "apps.api.auth.APITokenAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
    "DEFAULT_PAGINATION_CLASS":
        "rest_framework.pagination.LimitOffsetPagination",
    "PAGE_SIZE": 50,
    "DEFAULT_THROTTLE_RATES": {"user": "600/min"},
}

SPECTACULAR_SETTINGS = {
    "TITLE": "ИСОБ API",
    "VERSION": "v1",
    "SERVE_INCLUDE_SCHEMA": False,
}

LANGUAGE_CODE = "ru"
TIME_ZONE = os.environ.get("TZ", "UTC")
USE_I18N = True
USE_TZ = True

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_DIRS = [BASE_DIR / "static"]
MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

# --- Email ---
EMAIL_BACKEND = os.environ.get("EMAIL_BACKEND", "django.core.mail.backends.console.EmailBackend")
EMAIL_HOST = os.environ.get("EMAIL_HOST", "")
EMAIL_PORT = int(os.environ.get("EMAIL_PORT") or 25)
EMAIL_HOST_USER = os.environ.get("EMAIL_HOST_USER", "")
EMAIL_HOST_PASSWORD = os.environ.get("EMAIL_HOST_PASSWORD", "")
EMAIL_USE_TLS = os.environ.get("EMAIL_USE_TLS", "0") == "1"
EMAIL_USE_SSL = os.environ.get("EMAIL_USE_SSL", "0") == "1"
EMAIL_TIMEOUT = 10
DEFAULT_FROM_EMAIL = os.environ.get("DEFAULT_FROM_EMAIL", "siem@localhost")



# ---- Логирование ----
# В dev - вывод в консоль (StatReloader). В prod - ротация файлов + stdout.
import os as _os
_LOG_DIR = BASE_DIR / "logs"
_LOG_DIR.mkdir(exist_ok=True)

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "verbose": {
            "format": "{asctime} {levelname} {name} {message}",
            "style": "{",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "verbose",
        },
        "file": {
            "class": "logging.handlers.RotatingFileHandler",
            "filename": str(_LOG_DIR / "siem.log"),
            "maxBytes": 10 * 1024 * 1024,  # 10 МБ
            "backupCount": 5,
            "formatter": "verbose",
            "encoding": "utf-8",
        },
    },
    "loggers": {
        "django.request": {
            "handlers": ["console", "file"],
            "level": "WARNING",
            "propagate": False,
        },
        "siem": {
            "handlers": ["console", "file"],
            "level": "INFO",
            "propagate": False,
        },
        "signatures": {
            "handlers": ["console", "file"],
            "level": "INFO",
            "propagate": False,
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "INFO",
    },
}


# ---- Безопасность сессий ----
# Автовыход после 2 часов неактивности
SESSION_COOKIE_AGE = 2 * 60 * 60  # 7200 секунд
SESSION_SAVE_EVERY_REQUEST = True  # обновляем срок жизни при каждом запросе
SESSION_EXPIRE_AT_BROWSER_CLOSE = False  # можно поменять на True если нужно


# ---- Кэш (Valkey) ----
REDIS_URL = os.environ.get("REDIS_URL", "redis://valkey:6379/0")
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        # база 1, чтобы не пересекаться со счётчиками коррелятора в базе 0
        "LOCATION": REDIS_URL.rsplit("/", 1)[0] + "/1",
        "TIMEOUT": 300,
        # Valkey недоступен - кэш отвечает ошибкой за секунду, а не висит
        "OPTIONS": {"socket_connect_timeout": 1, "socket_timeout": 1},
    }
}

# Отдельный ключ шифрования API-ключей провайдеров ИИ.
# Если не задан, используется производный от SECRET_KEY (как раньше).
AI_ENCRYPTION_KEY = os.environ.get("AI_ENCRYPTION_KEY", "")

# Адрес интерфейса для ссылок в уведомлениях
ISOB_BASE_URL = os.environ.get("ISOB_BASE_URL", "https://siem.vis.center")

# Адрес приёма событий в примерах на карточке интеграции.
# Все пути на одном домене: /ingest/, /api/, /webhooks/.
ISOB_INGEST_URL = os.environ.get("ISOB_INGEST_URL", ISOB_BASE_URL).rstrip("/")
# Ограничение нагрузки на модели ИИ
# Повторное такое же задание по тому же объекту не создаётся N минут (0 - без ограничения)
AI_DEDUP_MINUTES = int(os.environ.get("AI_DEDUP_MINUTES") or 10)
# Не больше N заданий в час на организацию (0 - без ограничения)
AI_JOBS_PER_HOUR = int(os.environ.get("AI_JOBS_PER_HOUR") or 60)


# ---- REST API и Swagger ----
# Bearer-токен проверяется раньше сессии: в Swagger после «Authorize»
# запросы идут с правами и организацией токена, а не вошедшего пользователя.
REST_FRAMEWORK["DEFAULT_AUTHENTICATION_CLASSES"] = [
    "apps.api.auth.APITokenAuthentication",
    "rest_framework.authentication.SessionAuthentication",
]

SPECTACULAR_SETTINGS.update({
    "TITLE": "ИСОБ REST API",
    "VERSION": "1.1",
    "DESCRIPTION": (
        "Программный интерфейс ИСОБ для внешних систем: системы заявок, оркестрации, "
        "межсетевые экраны, отчётность.\n\n"
        "**Только чтение.** Статусы оповещений и инцидентов меняются в интерфейсе ИСОБ.\n\n"
        "### Авторизация\n"
        "1. Выпустите токен: меню пользователя → «API-токены», область `read`.\n"
        "2. Передавайте его в заголовке `Authorization: Bearer <токен>`.\n"
        "3. Здесь, в документации, нажмите **Authorize** и вставьте токен.\n\n"
        "Токен с привязкой к организации видит только её данные, без привязки - все организации владельца.\n\n"
        "### Коды ответа\n"
        "| Код | Значение |\n|-|-|\n"
        "| 200 | запрос выполнен |\n"
        "| 400 | неверный параметр, например дата не в ISO 8601 |\n"
        "| 401 | токен не передан, неверен, отозван или просрочен |\n"
        "| 403 | у токена нет области `read` |\n"
        "| 404 | объект не найден или относится к другой организации |\n"
        "| 429 | превышено ограничение: 600 запросов в минуту |\n\n"
        "### Списки\n"
        "Постраничный вывод: `limit` (по умолчанию 50, не больше 500) и `offset`. "
        "Ответ: `{\"count\", \"next\", \"previous\", \"results\"}`. "
        "Несколько значений параметра перечисляются через запятую: `severity=critical,high`.\n\n"
        "### Пример\n"
        "```\ncurl -H \"Authorization: Bearer <токен>\" \\\n"
        "  \"" + ISOB_BASE_URL + "/api/v1/alerts/?severity=critical,high&status=new\"\n```"
    ),
    "SCHEMA_PATH_PREFIX": r"/api/v1",
    "SERVE_INCLUDE_SCHEMA": False,
    # схема - по сессии или токену; страница документации - после входа (config/urls.py)
    "SERVE_PERMISSIONS": ["rest_framework.permissions.IsAuthenticated"],
    "SERVERS": [{"url": ISOB_BASE_URL, "description": "ИСОБ"}],
    "TAGS": [
        {"name": "Оповещения", "description": "Срабатывания правил обнаружения"},
        {"name": "Инциденты", "description": "Расследования: статус, приоритет, ответственный, привязанные оповещения"},
        {"name": "Мониторинг", "description": "Проверка доступности ИСОБ, без авторизации"},
    ],
    "ENUM_NAME_OVERRIDES": {
        "AlertStatusEnum": "apps.alerts.models.Alert.Status",
        "IncidentStatusEnum": "apps.incidents.models.Incident.Status",
        "SeverityEnum": "apps.alerts.models.Alert.Severity",
        "IncidentPriorityEnum": "apps.incidents.models.Incident.Priority",
        "AssetKindEnum": "apps.assets.models.Asset.Kind",
    },
    # redoc@latest с CDN может не отрисоваться (белый экран) - фиксируем версию
    "REDOC_DIST": "https://cdn.jsdelivr.net/npm/redoc@2.1.5",
    "SWAGGER_UI_SETTINGS": {
        "persistAuthorization": True,
        "displayRequestDuration": True,
        "filter": True,
        "docExpansion": "list",
        "defaultModelsExpandDepth": 0,
        "tryItOutEnabled": True,
    },
})
