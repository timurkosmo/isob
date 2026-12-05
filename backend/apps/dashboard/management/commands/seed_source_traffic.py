# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Генерация демо-потока событий и статистики для источников.

python manage.py seed_source_traffic --org vis_center
python manage.py seed_source_traffic --org vis_center --days 7 --min-eps 0.05 --max-eps 8
"""
import random
from datetime import timedelta

from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.utils import timezone

from apps.accounts.models import Organization
from apps.sources.models import Source
from apps.events.store import EventStore

PATHS_WEB = [
    "/", "/login", "/logout", "/admin", "/health",
    "/api/v1/users", "/api/v1/orders", "/api/v1/pay",
    "/api/v1/search", "/api/v1/products", "/api/v1/upload",
    "/static/app.js", "/static/style.css", "/favicon.ico",
    "/wp-login.php", "/.env", "/robots.txt", "/.git/config",
]
PATHS_API = [
    "/v1/complete", "/v1/chat", "/v1/embeddings",
    "/v1/models", "/v1/health", "/v1/usage",
]
METHODS_WEB = ["GET","GET","GET","GET","POST","POST","PUT","DELETE","HEAD"]
METHODS_API = ["POST","POST","POST","GET","GET"]
STATUS_NORMAL = [200,200,200,200,200,200,204,302]
STATUS_ERROR  = [400,401,403,404,500,502,504]
UAS = [
    "Mozilla/5.0 (X11; Linux x86_64)", "Mozilla/5.0 (Windows NT 10.0; Win64)",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X)",
    "curl/8.1.2", "python-requests/2.31", "Go-http-client/1.1",
    "sqlmap/1.7.11", "Googlebot/2.1", "Nmap Scripting Engine",
    "", "-",
]
COUNTRIES_WEIGHTED = [
    ("RU", 50), ("DE", 10), ("US", 10), ("CN", 8),
    ("NL", 5), ("FR", 5), ("BR", 4), ("IR", 4), ("UA", 4),
]


def _random_ip():
    return (f"{random.randint(1,223)}.{random.randint(0,255)}."
            f"{random.randint(0,255)}.{random.randint(1,254)}")


def _weighted(choices):
    population, weights = zip(*choices)
    return random.choices(population, weights=weights, k=1)[0]


class Command(BaseCommand):
    help = "Нагенерировать события и обновить статистику по каждому источнику"

    def add_arguments(self, parser):
        parser.add_argument("--org", required=True,
                            help="slug организации; 'all' — все")
        parser.add_argument("--days", type=int, default=7)
        parser.add_argument("--min-eps", type=float, default=0.03,
                            help="минимальный средний EPS для источника")
        parser.add_argument("--max-eps", type=float, default=5.0,
                            help="максимальный средний EPS для источника")
        parser.add_argument("--error-rate", type=float, default=0.1,
                            help="доля ошибочных ответов (4xx/5xx) в норме")
        parser.add_argument("--max-events-per-source", type=int, default=4000,
                            help="страховка, чтобы не залить базу")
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
        window_seconds = o["days"] * 86400

        total_events = 0
        for org in orgs:
            sources = list(Source.objects.for_org(org).select_related("asset"))
            if not sources:
                self.stdout.write(f"{org.slug}: нет источников"); continue

            for s in sources:
                # пропускаем выключенные и те, что «нет данных» — пусть выглядят как нет данных
                if not s.enabled:
                    continue
                target_eps = round(random.uniform(o["min_eps"], o["max_eps"]), 2)
                total = min(int(target_eps * window_seconds),
                            o["max_events_per_source"])
                if total < 20:
                    total = random.randint(20, 80)

                is_api = "api" in (s.asset.name.lower() if s.asset else "") \
                         or s.kind == "app_json"
                paths   = PATHS_API if is_api else PATHS_WEB
                methods = METHODS_API if is_api else METHODS_WEB

                batch = []
                for _ in range(total):
                    # ночью меньше трафика
                    offset = random.randint(0, window_seconds)
                    ts = now - timedelta(seconds=offset)
                    hour = ts.hour
                    if hour < 6 and random.random() < 0.7:
                        # прореживаем ночные часы
                        offset = random.randint(0, window_seconds)
                        ts = now - timedelta(seconds=offset)

                    is_error = random.random() < o["error_rate"]
                    status = random.choice(STATUS_ERROR if is_error else STATUS_NORMAL)

                    batch.append({
                        "organization_id": org.id,
                        "asset_id": s.asset_id,
                        "source_id": s.id,
                        "@timestamp": ts.isoformat(),
                        "event": {"kind":"event", "category":"web",
                                  "dataset": s.kind},
                        "source": {"ip": _random_ip(),
                                   "geo": {"country_iso_code": _weighted(COUNTRIES_WEIGHTED)}},
                        "http": {"request":  {"method": random.choice(methods),
                                              "bytes": random.randint(100, 4000)},
                                 "response": {"status_code": status,
                                              "bytes": random.randint(200, 20000)}},
                        "url":  {"path": random.choice(paths)},
                        "user_agent": {"original": random.choice(UAS)},
                    })
                    if len(batch) >= 2000:
                        store.write_batch(batch); batch.clear()
                if batch:
                    store.write_batch(batch)

                # Обновим статистику источника
                recent = now - timedelta(minutes=random.randint(1, 20))
                s.eps = target_eps
                s.last_event_at = recent
                s.parse_error_rate = round(random.uniform(0, 0.05), 4)
                s.state = Source.State.OK
                s.save(update_fields=["eps","last_event_at",
                                       "parse_error_rate","state"])
                total_events += total
                self.stdout.write(
                    f"  {org.slug}/{s.name}: {total} событий, EPS≈{target_eps}")

            # Два-три источника оставим с «задержкой» и «нет данных» для реалистичности
            problem = random.sample(sources, k=min(3, len(sources)))
            for i, s in enumerate(problem):
                if i == 0:
                    s.state = Source.State.DELAY
                    s.last_event_at = now - timedelta(hours=random.randint(2, 6))
                elif i == 1:
                    s.state = Source.State.NODATA
                    s.last_event_at = now - timedelta(hours=random.randint(24, 72))
                else:
                    s.state = Source.State.ERROR
                    s.parse_error_rate = round(random.uniform(0.15, 0.35), 4)
                s.save(update_fields=["state","last_event_at","parse_error_rate"])

        self.stdout.write(self.style.SUCCESS(
            f"Готово. Создано событий: {total_events}"))
