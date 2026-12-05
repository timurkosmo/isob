# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Заполнить ИИ-раздел демо-данными: модели и задания."""
import random
from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone

from apps.accounts.models import Organization
from apps.ai.models import AIModel, AIJob
from apps.incidents.models import Incident
from apps.alerts.models import Alert


MODELS = [
    ("anomaly_iforest",     "0.1",  "anomaly",   {"precision": 0.78, "recall": 0.64}),
    ("classifier_web",      "0.3",  "classify",  {"f1": 0.81, "accuracy": 0.87}),
    ("summarizer_qwen2.5",  "7b-q4","summarize", {"rouge_l": 0.42}),
]

JOB_TYPES = ["summarize_incident", "classify_event",
             "classify_alert", "score_anomaly"]
WORKERS = ["gpu-0:summarizer", "gpu-1:classifier", "gpu-0:anomaly"]


class Command(BaseCommand):
    help = "Заполнить разделы ИИ демо-данными"

    def add_arguments(self, parser):
        parser.add_argument("--org", required=True)
        parser.add_argument("--jobs", type=int, default=30)
        parser.add_argument("--seed", type=int, default=None)

    def handle(self, *args, **opts):
        if opts["seed"] is not None:
            random.seed(opts["seed"])

        org = Organization.objects.get(slug=opts["org"])
        now = timezone.now()

        # Модели
        for name, version, task, metrics in MODELS:
            AIModel.objects.update_or_create(
                name=name, version=version,
                defaults={"task": task, "metrics": metrics,
                          "is_active": True})

        # Задания
        incidents = list(Incident.objects.for_org(org)[:50])
        alerts    = list(Alert.objects.for_org(org)[:200])

        for _ in range(opts["jobs"]):
            t = random.choice(JOB_TYPES)
            if t == "summarize_incident" and incidents:
                obj = random.choice(incidents)
                object_type, object_id = "incident", obj.id
            elif t in ("classify_alert",) and alerts:
                obj = random.choice(alerts)
                object_type, object_id = "alert", obj.id
            else:
                object_type, object_id = "event", random.randint(1, 5000)

            created = now - timedelta(minutes=random.randint(0, 60 * 24))
            status  = random.choices(
                ["done", "done", "done", "run", "queued", "fail"],
                [50, 30, 10, 5, 3, 2])[0]
            started = None; finished = None; duration = 0; error = ""
            if status in ("run", "done", "fail"):
                started = created + timedelta(seconds=random.randint(1, 60))
            if status in ("done", "fail"):
                duration = random.randint(200, 15000)
                finished = started + timedelta(milliseconds=duration)
            if status == "fail":
                error = random.choice([
                    "CUDA out of memory",
                    "model timeout after 30s",
                    "invalid payload: missing field 'events'",
                ])

            AIJob.objects.create(
                organization=org,
                type=t,
                object_type=object_type,
                object_id=object_id,
                status=status,
                payload={"items": random.randint(1, 30)},
                result=({"summary": "Пример сводки, сгенерированной моделью",
                         "confidence": round(random.uniform(0.6, 0.98), 2)}
                        if status == "done" else {}),
                worker_id=random.choice(WORKERS),
                started_at=started,
                finished_at=finished,
                duration_ms=duration,
                error=error,
                created_at=created,
            )

        self.stdout.write(self.style.SUCCESS(
            f"Готово: org={org.slug} jobs={opts['jobs']}"))
