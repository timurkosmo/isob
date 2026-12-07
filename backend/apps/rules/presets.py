# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Пресеты правил: типовые сценарии с параметрами.

Пользователь выбирает шаблон, задаёт параметры (порог, окно),
а Sigma YAML собирается автоматически.
"""

PRESETS = [
    {
        "id": "login_bruteforce",
        "name": "Подбор пароля (неудачные входы)",
        "description": "Серия неудачных входов с одного IP за короткое время.",
        "severity": "high",
        "kind": "threshold",
        "attack": ["T1110"],
        "owasp": ["A07"],
        "params": [
            {"key": "threshold", "label": "Порог срабатываний",
             "type": "int", "default": 30, "min": 2, "max": 10000},
            {"key": "window", "label": "Временное окно",
             "type": "window", "default": "5m",
             "options": [("1m","1 минута"), ("5m","5 минут"),
                          ("10m","10 минут"), ("30m","30 минут"),
                          ("1h","1 час")]},
        ],
        "template": """title: {name}
description: Больше {threshold} неудачных входов с одного IP за {window}
logsource:
  product: isob
  service: auth
detection:
  selection:
    event.category: authentication
    event.outcome: failure
  timeframe: {window}
  condition: selection | count() by source.ip > {threshold}
level: {severity}
tags:
  - attack.t1110
""",
    },
    {
        "id": "web_bruteforce",
        "name": "Веб: подбор пароля (401/403)",
        "description": "Множественные ответы 401/403 на страницах входа.",
        "severity": "high",
        "kind": "threshold",
        "attack": ["T1110"],
        "owasp": ["A07"],
        "params": [
            {"key": "threshold", "label": "Порог ответов 401/403",
             "type": "int", "default": 20, "min": 5, "max": 10000},
            {"key": "window", "label": "Временное окно",
             "type": "window", "default": "5m",
             "options": [("1m","1 минута"), ("5m","5 минут"),
                          ("10m","10 минут"), ("30m","30 минут")]},
        ],
        "template": """title: {name}
description: Больше {threshold} ответов 401/403 с одного IP за {window}
logsource:
  product: web
detection:
  selection:
    url.path|contains:
      - '/login'
      - '/auth'
      - '/admin'
    http.response.status_code:
      - 401
      - 403
  timeframe: {window}
  condition: selection | count() by source.ip > {threshold}
level: {severity}
tags:
  - attack.t1110
""",
    },
    {
        "id": "path_scan",
        "name": "Сканирование путей (массовые 404)",
        "description": "Один IP получает много 404 по разным путям.",
        "severity": "medium",
        "kind": "threshold",
        "attack": ["T1595"],
        "owasp": [],
        "params": [
            {"key": "threshold", "label": "Уникальных путей с 404",
             "type": "int", "default": 25, "min": 5, "max": 1000},
            {"key": "window", "label": "Временное окно",
             "type": "window", "default": "5m",
             "options": [("5m","5 минут"), ("15m","15 минут"), ("1h","1 час")]},
        ],
        "template": """title: {name}
description: Больше {threshold} уникальных 404-путей с одного IP за {window}
logsource:
  product: web
detection:
  selection:
    http.response.status_code: 404
  timeframe: {window}
  condition: selection | count_distinct(url.path) by source.ip > {threshold}
level: {severity}
tags:
  - attack.t1595
""",
    },
    {
        "id": "http_5xx_spike",
        "name": "Всплеск HTTP 5xx-ошибок",
        "description": "Доля серверных ошибок резко выросла.",
        "severity": "medium",
        "kind": "threshold",
        "attack": [],
        "owasp": [],
        "params": [
            {"key": "threshold", "label": "Порог 5xx-ответов",
             "type": "int", "default": 50, "min": 10, "max": 100000},
            {"key": "window", "label": "Временное окно",
             "type": "window", "default": "5m",
             "options": [("1m","1 минута"), ("5m","5 минут"),
                          ("10m","10 минут")]},
        ],
        "template": """title: {name}
description: Больше {threshold} ответов 5xx за {window}
logsource:
  product: web
detection:
  errors:
    http.response.status_code:
      - 500
      - 502
      - 503
      - 504
  timeframe: {window}
  condition: errors | count() > {threshold}
level: {severity}
""",
    },
    {
        "id": "api_rate_abuse",
        "name": "Злоупотребление API (высокая частота)",
        "description": "Один IP делает слишком много запросов к /api/*.",
        "severity": "medium",
        "kind": "threshold",
        "attack": ["T1499"],
        "owasp": ["A04"],
        "params": [
            {"key": "threshold", "label": "Запросов к /api/*",
             "type": "int", "default": 300, "min": 10, "max": 100000},
            {"key": "window", "label": "Временное окно",
             "type": "window", "default": "1m",
             "options": [("30s","30 секунд"), ("1m","1 минута"),
                          ("5m","5 минут")]},
        ],
        "template": """title: {name}
description: Больше {threshold} запросов к /api/* от одного IP за {window}
logsource:
  product: web
detection:
  api:
    url.path|startswith: '/api/'
  timeframe: {window}
  condition: api | count() by source.ip > {threshold}
level: {severity}
tags:
  - attack.t1499
""",
    },
    {
        "id": "sql_injection",
        "name": "Признаки SQL-инъекции",
        "description": "Ключевые слова SQL в параметрах запроса.",
        "severity": "critical",
        "kind": "simple",
        "attack": ["T1190"],
        "owasp": ["A03"],
        "params": [],
        "template": """title: {name}
description: Признаки SQL-инъекции в параметрах запроса
logsource:
  product: web
detection:
  v1:
    url.query|re: '(?i)(union\\s+select|or\\s+1=1|sleep\\(|information_schema)'
  condition: v1
level: {severity}
tags:
  - attack.t1190
""",
    },
    {
        "id": "xss",
        "name": "Признаки XSS",
        "description": "Фрагменты скриптов в параметрах запроса.",
        "severity": "high",
        "kind": "simple",
        "attack": ["T1059.007"],
        "owasp": ["A03"],
        "params": [],
        "template": """title: {name}
description: Признаки XSS в параметрах запроса
logsource:
  product: web
detection:
  v1:
    url.query|re: '(?i)(<script|javascript:|onerror=|onload=)'
  condition: v1
level: {severity}
tags:
  - attack.t1059.007
""",
    },
]


def get_preset(preset_id: str):
    for p in PRESETS:
        if p["id"] == preset_id:
            return p
    return None


def build_yaml(preset: dict, params: dict, rule_name: str) -> str:
    """Подставляет параметры в шаблон."""
    import json
    ctx = {
        # в кавычках: двоеточие в названии («Веб: ...») ломает YAML
        "name": json.dumps(rule_name or preset["name"], ensure_ascii=False),
        "severity": preset["severity"],
    }
    for p in preset["params"]:
        key = p["key"]
        val = params.get(key, p.get("default"))
        ctx[key] = val
    return preset["template"].format(**ctx)
