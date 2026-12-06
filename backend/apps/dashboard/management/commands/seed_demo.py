# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Генератор демо-данных под реальные активы компаний ВИС."""
import random
from datetime import timedelta

from django.core.management.base import BaseCommand, CommandError
from django.db import connection, transaction
from django.utils import timezone

from apps.accounts.models import Organization, User, Membership
from apps.assets.models import Asset, AssetGroup
from apps.sources.builtin import ensure_builtin_sources
from apps.sources.models import Source
from apps.integrations.models import Integration
from apps.rules.models import Rule
from apps.alerts.models import Alert
from apps.incidents.models import Incident, TimelineEntry
from apps.incidents.numbering import next_number
from apps.lists.models import TableList
from apps.events.store import EventStore

from . import _demo_data as D
from ._demo_rules import DEMO_RULES

WEB_KINDS = ("service", "site", "platform")
WEB_SOURCE_KINDS = ["nginx_access", "nginx_error", "app_json",
                    "auth_service", "waf_modsecurity"]


class Command(BaseCommand):
    help = "Заполнить организацию демо-данными ВИС"

    def add_arguments(self, parser):
        parser.add_argument("--org", required=True, help="slug: vis_center или vis_protect")
        parser.add_argument("--events", type=int, default=5000)
        parser.add_argument("--alerts", type=int, default=120)
        parser.add_argument("--incidents", type=int, default=12)
        parser.add_argument("--days", type=int, default=7)
        parser.add_argument("--seed", type=int, default=None)
        parser.add_argument("--reset", action="store_true")

    @transaction.atomic
    def handle(self, *args, **o):
        if o["seed"] is not None:
            random.seed(o["seed"])
        try:
            org = Organization.objects.get(slug=o["org"])
        except Organization.DoesNotExist:
            raise CommandError(f"Организация {o['org']} не найдена. "
                               "Создайте её через bootstrap_platform.")
        if o["org"] not in D.ASSETS:
            raise CommandError(f"Нет шаблона активов для {o['org']}")

        if o["reset"]:
            self._reset(org)

        self._seed_users(org, o["org"])
        groups = self._seed_groups(org, o["org"])
        assets = self._seed_assets(org, o["org"], groups)
        integrations = self._seed_integrations(org, assets)
        rules = self._seed_rules(org)
        self._seed_lists(org)
        alerts = self._seed_alerts(org, rules, assets, o["alerts"], o["days"])
        self._seed_incidents(org, alerts, assets, o["incidents"])
        self._seed_events(org, assets, integrations, o["events"], o["days"])

        self.stdout.write(self.style.SUCCESS(
            f"Готово: {org.slug} groups={len(groups)} assets={len(assets)} "
            f"integrations={len(integrations)} rules={len(rules)} alerts={len(alerts)}"))

    def _reset(self, org):
        Alert.objects.for_org(org).delete()
        Incident.objects.for_org(org).delete()
        Integration.objects.for_org(org).delete()
        Source.objects.for_org(org).filter(is_builtin=False).delete()
        TableList.objects.for_org(org).delete()
        Asset.objects.for_org(org).delete()
        AssetGroup.objects.for_org(org).delete()
        Rule.objects.for_org(org).delete()
        with connection.cursor() as cur:
            cur.execute("DELETE FROM raw_events WHERE organization_id = %s", [org.id])

    def _seed_users(self, org, slug_key):
        users, domain = D.DEMO_USERS[slug_key]
        for username, first, last, role, local in users:
            u, created = User.objects.get_or_create(
                username=username,
                defaults={"first_name": first, "last_name": last,
                          "email": f"{local}@{domain}"})
            if created:
                u.set_password("demo12345")
                u.save()
            Membership.objects.get_or_create(
                user=u, organization=org, defaults={"role": role})

    def _seed_groups(self, org, slug_key):
        out = {}
        for slug, name, color in D.GROUPS[slug_key]:
            g, _ = AssetGroup.objects.get_or_create(
                organization=org, slug=slug,
                defaults={"name": name, "color": color})
            out[slug] = g
        return out

    def _seed_assets(self, org, slug_key, groups):
        out = []
        for name, kind, env, crit, domains, owner, group_slug, tags in D.ASSETS[slug_key]:
            a, _ = Asset.objects.get_or_create(
                organization=org, name=name,
                defaults=dict(kind=kind, environment=env, criticality=crit,
                              domains=domains, owner=owner, tags=tags,
                              status="confirmed", group=groups.get(group_slug)))
            out.append(a)
        return out

    def _seed_integrations(self, org, assets):
        """Веб-активам 1-2 веб-источника, серверам syslog."""
        sources = ensure_builtin_sources(org)
        now = timezone.now()
        out = []
        for a in assets:
            if a.kind in WEB_KINDS:
                kinds = random.sample(WEB_SOURCE_KINDS, k=random.randint(1, 2))
                transport = Integration.Transport.HTTP
            elif a.kind == "host":
                kinds = ["syslog"]
                transport = Integration.Transport.SYSLOG
            else:
                continue
            for kind in kinds:
                src = sources[kind]
                i, _ = Integration.objects.get_or_create(
                    organization=org, name=f"{a.name} - {src.name}",
                    defaults=dict(
                        asset=a, source=src, transport=transport,
                        state=random.choices(["ok", "delay", "no_data"], [85, 10, 5])[0],
                        last_event_at=now - timedelta(seconds=random.randint(1, 3600)),
                        eps=round(random.uniform(0.1, 50), 2)))
                out.append(i)
        return out

    def _seed_rules(self, org):
        rules = []
        for item in DEMO_RULES:
            r, created = Rule.objects.get_or_create(
                organization=org, slug=item["slug"],
                defaults=dict(
                    name=item["name"], severity=item["severity"],
                    kind=item["kind"], attack_techniques=item["attack"],
                    owasp=item["owasp"], description=item["description"],
                    sigma_yaml=item["sigma"], state="enabled", version=1))
            if not created and not r.sigma_yaml:
                r.sigma_yaml = item["sigma"]
                r.save(update_fields=["sigma_yaml"])
            rules.append(r)
        return rules

    def _seed_lists(self, org):
        for name, kind in [("Сканировали за 24ч", "dynamic"),
                           ("Офисные IP", "static"),
                           ("Заблокировано на WAF", "dynamic")]:
            lst, _ = TableList.objects.get_or_create(
                organization=org, name=name, defaults={"kind": kind})
            if not lst.entries.exists():
                for _ in range(random.randint(10, 20)):
                    lst.entries.create(value=self._ip(), added_by="seed")

    def _seed_alerts(self, org, rules, assets, count, days):
        now = timezone.now()
        web_assets = [a for a in assets if a.kind in WEB_KINDS] or assets
        out = []
        for _ in range(count):
            r = random.choice(rules)
            created = now - timedelta(minutes=random.randint(0, 60 * 24 * days))
            a = Alert.objects.create(
                organization=org, rule=r, asset=random.choice(web_assets),
                severity=r.severity, subject_ip=self._ip(),
                subject_user=random.choice(["", "jdoe", "msmith", "root", "admin"]),
                status=random.choices(
                    ["new", "in_progress", "false", "confirmed", "in_incident"],
                    [50, 20, 10, 10, 10])[0],
                evidence_count=random.randint(1, 50))
            # auto_now_add перезаписывает created_at при create(), правим отдельно
            Alert.objects.filter(pk=a.pk).update(created_at=created, updated_at=created)
            a.created_at = created
            out.append(a)
        return out

    def _seed_incidents(self, org, alerts, assets, count):
        now = timezone.now()
        for _ in range(count):
            created = now - timedelta(hours=random.randint(1, 24 * 7))
            status = random.choice(["analysis", "contain", "eradicate",
                                    "recover", "closed", "false"])
            inc = Incident.objects.create(
                organization=org, number=next_number(org),
                title=random.choice(D.INCIDENT_TITLES), status=status,
                priority=random.choice(["p1", "p2", "p3", "p4"]),
                category=random.choice(["bruteforce", "injection", "recon",
                                        "dos", "misuse"]))
            upd = {"created_at": created}
            if status in ("closed", "false"):
                upd["closed_at"] = min(now, created + timedelta(hours=random.randint(1, 48)))
            Incident.objects.filter(pk=inc.pk).update(**upd)

            inc.assets.set(random.sample(assets, k=random.randint(1, 3)))
            for a in random.sample(alerts, k=min(5, len(alerts))):
                TimelineEntry.objects.create(
                    organization=org, incident=inc, kind="alert",
                    occurred_at=a.created_at,
                    payload={"alert_id": a.id, "rule": a.rule.name if a.rule else ""})

    def _seed_events(self, org, assets, integrations, count, days):
        web_ids = {a.id for a in assets if a.kind in WEB_KINDS}
        pool = [i for i in integrations if i.asset_id in web_ids] or integrations
        if not pool:
            return
        store = EventStore()
        now = timezone.now()
        batch = []
        for _ in range(count):
            i = random.choice(pool)
            ts = now - timedelta(seconds=random.randint(0, 86400 * days))
            batch.append({
                "organization_id": org.id,
                "asset_id": i.asset_id,
                "source_id": i.source_id,
                "integration_id": i.id,
                "@timestamp": ts.isoformat(),
                "event": {"kind": "event", "category": "web"},
                "source": {"ip": self._ip(),
                           "geo": {"country_iso_code": random.choice(D.COUNTRIES)}},
                "http": {"request": {"method": random.choice(D.METHODS)},
                         "response": {"status_code": random.choice(D.STATUSES)}},
                "url": {"path": random.choice(D.PATHS)},
                "user_agent": {"original": random.choice(D.USER_AGENTS)},
            })
            if len(batch) >= 1000:
                store.write_batch(batch)
                batch.clear()
        if batch:
            store.write_batch(batch)

    @staticmethod
    def _ip():
        return (f"{random.randint(1, 223)}.{random.randint(0, 255)}."
                f"{random.randint(0, 255)}.{random.randint(1, 254)}")
