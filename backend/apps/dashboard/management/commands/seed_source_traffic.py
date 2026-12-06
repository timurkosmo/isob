# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Генерация демо-потока событий и статистики по интеграциям.

python manage.py seed_source_traffic --org vis_center
python manage.py seed_source_traffic --org all --days 7 --max-eps 8
"""
import random
from datetime import timedelta

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from apps.accounts.models import Organization
from apps.integrations.models import Integration
from apps.events.store import EventStore

PATHS_WEB = [
    "/", "/login", "/logout", "/admin", "/health",
    "/api/v1/users", "/api/v1/orders", "/api/v1/pay",
    "/api/v1/search", "/api/v1/products", "/api/v1/upload",
    "/static/app.js", "/static/style.css", "/favicon.ico",
    "/wp-login.php", "/.env", "/robots.txt", "/.git/config",
]
PATHS_API = ["/v1/complete", "/v1/chat", "/v1/embeddings",
             "/v1/models", "/v1/health", "/v1/usage"]
METHODS_WEB = ["GET", "GET", "GET", "GET", "POST", "POST", "PUT", "DELETE", "HEAD"]
METHODS_API = ["POST", "POST", "POST", "GET", "GET"]
STATUS_NORMAL = [200, 200, 200, 200, 200, 200, 204, 302]
STATUS_ERROR = [400, 401, 403, 404, 500, 502, 504]
UAS = [
    "Mozilla/5.0 (X11; Linux x86_64)", "Mozilla/5.0 (Windows NT 10.0; Win64)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X)",
    "curl/8.1.2", "python-requests/2.31", "Go-http-client/1.1",
    "sqlmap/1.7.11", "Googlebot/2.1", "Nmap Scripting Engine", "", "-",
]
COUNTRIES = [("RU", 50), ("DE", 10), ("US", 10), ("CN", 8),
             ("NL", 5), ("FR", 5), ("BR", 4), ("IR", 4), ("UA", 4)]


def _ip():
    return (f"{random.randint(1, 223)}.{random.randint(0, 255)}."
            f"{random.randint(0, 255)}.{random.randint(1, 254)}")


def _country():
    names, weights = zip(*COUNTRIES)
    return random.choices(names, weights=weights, k=1)[0]


def _random_ts(now, window_seconds):
    ts = now - timedelta(seconds=random.randint(0, window_seconds))
    # ночью трафика меньше: большую часть ночных событий переносим
    if ts.hour < 6 and random.random() < 0.7:
        ts = now - timedelta(seconds=random.randint(0, window_seconds))
    return ts


class Command(BaseCommand):
    help = "Нагенерировать события и обновить статистику по каждой интеграции"

    def add_arguments(self, parser):
        parser.add_argument("--org", required=True, help="slug организации или 'all'")
        parser.add_argument("--days", type=int, default=7)
        parser.add_argument("--min-eps", type=float, default=0.03)
        parser.add_argument("--max-eps", type=float, default=5.0)
        parser.add_argument("--error-rate", type=float, default=0.1,
                            help="доля ответов 4xx/5xx")
        parser.add_argument("--max-events-per-source", type=int, default=4000,
                            help="ограничение на одну интеграцию")
        parser.add_argument("--seed", type=int, default=None)

    @transaction.atomic
    def handle(self, *args, **o):
        if o["seed"] is not None:
            random.seed(o["seed"])

        if o["org"] == "all":
            orgs = list(Organization.objects.filter(is_active=True))
        else:
            try:
                orgs = [Organization.objects.get(slug=o["org"])]
            except Organization.DoesNotExist:
                raise CommandError(f"Организация {o['org']} не найдена")

        store = EventStore()
        now = timezone.now()
        window = o["days"] * 86400
        total_events = 0

        for org in orgs:
            integrations = list(Integration.objects.for_org(org)
                                .filter(enabled=True)
                                .select_related("asset", "source"))
            if not integrations:
                self.stdout.write(f"{org.slug}: нет интеграций, сначала seed_demo")
                continue

            for i in integrations:
                eps = round(random.uniform(o["min_eps"], o["max_eps"]), 2)
                total = min(int(eps * window), o["max_events_per_source"])
                total = max(total, random.randint(20, 80))

                is_api = "api" in i.asset.name.lower() or i.source.kind == "app_json"
                paths = PATHS_API if is_api else PATHS_WEB
                methods = METHODS_API if is_api else METHODS_WEB

                batch = []
                for _ in range(total):
                    is_error = random.random() < o["error_rate"]
                    batch.append({
                        "organization_id": org.id,
                        "asset_id": i.asset_id,
                        "source_id": i.source_id,
                        "integration_id": i.id,
                        "@timestamp": _random_ts(now, window).isoformat(),
                        "event": {"kind": "event", "category": "web",
                                  "dataset": i.source.kind},
                        "source": {"ip": _ip(), "geo": {"country_iso_code": _country()}},
                        "http": {"request": {"method": random.choice(methods),
                                             "bytes": random.randint(100, 4000)},
                                 "response": {"status_code": random.choice(
                                                  STATUS_ERROR if is_error else STATUS_NORMAL),
                                              "bytes": random.randint(200, 20000)}},
                        "url": {"path": random.choice(paths)},
                        "user_agent": {"original": random.choice(UAS)},
                    })
                    if len(batch) >= 2000:
                        store.write_batch(batch)
                        batch.clear()
                if batch:
                    store.write_batch(batch)

                i.eps = eps
                i.last_event_at = now - timedelta(minutes=random.randint(1, 20))
                i.parse_error_rate = round(random.uniform(0, 0.05), 4)
                i.state = Integration.State.OK
                i.save(update_fields=["eps", "last_event_at", "parse_error_rate", "state"])
                total_events += total
                self.stdout.write(f"  {org.slug}/{i.name}: {total} событий, EPS~{eps}")

            # несколько проблемных интеграций, чтобы был виден счётчик в меню
            for n, i in enumerate(random.sample(integrations, k=min(3, len(integrations)))):
                if n == 0:
                    i.state = Integration.State.DELAY
                    i.last_event_at = now - timedelta(hours=random.randint(2, 6))
                elif n == 1:
                    i.state = Integration.State.NODATA
                    i.last_event_at = now - timedelta(hours=random.randint(24, 72))
                else:
                    i.state = Integration.State.ERROR
                    i.parse_error_rate = round(random.uniform(0.15, 0.35), 4)
                i.save(update_fields=["state", "last_event_at", "parse_error_rate"])

        self.stdout.write(self.style.SUCCESS(f"Готово. Создано событий: {total_events}"))
