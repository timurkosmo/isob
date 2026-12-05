# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Полные демо-правила с реальным Sigma YAML и описанием."""

DEMO_RULES = [
    {
        "slug": "web-bruteforce",
        "name": "Подбор пароля к веб-приложению",
        "severity": "high",
        "kind": "threshold",
        "attack": ["T1110", "T1110.001"],
        "owasp": ["A07"],
        "description": (
            "Обнаруживает серию неудачных попыток входа с одного IP-адреса "
            "за короткое окно времени. Типичные признаки — большое количество "
            "ответов 401/403 на /login, /auth, /admin от одного источника."
        ),
        "sigma": """title: Web Bruteforce (login 401/403 burst)
id: 00000000-0000-0000-0000-000000000001
status: experimental
description: Множественные неудачные попытки входа с одного IP
logsource:
  product: web
  service: nginx_access
detection:
  selection:
    url.path|contains:
      - '/login'
      - '/auth'
      - '/admin'
    http.response.status_code:
      - 401
      - 403
  timeframe: 5m
  condition: selection | count() by source.ip > 20
level: high
tags:
  - attack.t1110
  - attack.credential_access
""",
    },
    {
        "slug": "web-sqli",
        "name": "Признаки SQL-инъекции",
        "severity": "critical",
        "kind": "simple",
        "attack": ["T1190"],
        "owasp": ["A03"],
        "description": (
            "Ключевые слова SQL (UNION SELECT, OR 1=1, SLEEP, INFORMATION_SCHEMA) "
            "в параметрах запроса или в теле POST. Срабатывает даже на один подозрительный запрос."
        ),
        "sigma": """title: SQL Injection patterns in HTTP request
id: 00000000-0000-0000-0000-000000000002
logsource:
  product: web
detection:
  v1:
    url.query|re: '(?i)(union\\s+select|or\\s+1=1|sleep\\(|information_schema)'
  v2:
    http.request.body|re: '(?i)(union\\s+select|or\\s+1=1|sleep\\(|information_schema)'
  condition: v1 or v2
level: critical
tags:
  - attack.t1190
""",
    },
    {
        "slug": "web-xss",
        "name": "Признаки XSS в параметрах запроса",
        "severity": "high",
        "kind": "simple",
        "attack": ["T1059.007"],
        "owasp": ["A03"],
        "description": (
            "Фрагменты скриптов (<script>, onerror=, javascript:) в query, "
            "fragment или в POST-данных. Часто сигнализирует о попытках "
            "отражённого или сохранённого XSS."
        ),
        "sigma": """title: XSS patterns in HTTP request
id: 00000000-0000-0000-0000-000000000003
logsource:
  product: web
detection:
  v1:
    url.query|re: '(?i)(<script|javascript:|onerror=|onload=)'
  v2:
    http.request.body|re: '(?i)(<script|javascript:|onerror=)'
  condition: v1 or v2
level: high
tags:
  - attack.t1059.007
""",
    },
    {
        "slug": "web-scan-404",
        "name": "Сканирование путей (массовые 404)",
        "severity": "medium",
        "kind": "threshold",
        "attack": ["T1595", "T1595.003"],
        "owasp": [],
        "description": (
            "Один IP за 5 минут получает много ответов 404 по разным путям. "
            "Типично для дорк-сканеров и средств поиска забытых админок/бэкапов."
        ),
        "sigma": """title: Path enumeration via 404 responses
id: 00000000-0000-0000-0000-000000000004
logsource: { product: web }
detection:
  selection:
    http.response.status_code: 404
  timeframe: 5m
  condition: selection | count_distinct(url.path) by source.ip > 25
level: medium
tags:
  - attack.t1595.003
""",
    },
    {
        "slug": "auth-impossible-travel",
        "name": "Невозможные перемещения (impossible travel)",
        "severity": "high",
        "kind": "multistep",
        "attack": ["T1078"],
        "owasp": ["A07"],
        "description": (
            "Один пользователь входит успешно из двух географически удалённых "
            "стран в интервале, невозможном для реального перемещения "
            "(< 1 часа между Москвой и Нью-Йорком)."
        ),
        "sigma": """title: Impossible travel between successful logins
id: 00000000-0000-0000-0000-000000000005
logsource: { product: auth }
detection:
  success:
    event.outcome: success
    event.action: login
  timeframe: 1h
  condition: success | count_distinct(source.geo.country_iso_code) by user.name > 1
level: high
tags:
  - attack.t1078
""",
    },
    {
        "slug": "admin-off-hours",
        "name": "Админ-вход вне рабочих часов",
        "severity": "medium",
        "kind": "simple",
        "attack": ["T1078.004"],
        "owasp": ["A07"],
        "description": (
            "Вход в /admin или в административный API с 22:00 до 06:00 "
            "по часовому поясу организации. Не инцидент сам по себе, но повод "
            "для проверки."
        ),
        "sigma": """title: Administrative login during off-hours
id: 00000000-0000-0000-0000-000000000006
logsource: { product: web }
detection:
  selection:
    url.path|startswith: '/admin'
    event.outcome: success
    hour:
      - 0
      - 1
      - 2
      - 3
      - 4
      - 5
      - 22
      - 23
  condition: selection
level: medium
tags:
  - attack.t1078.004
""",
    },
    {
        "slug": "waf-blocked-spike",
        "name": "Всплеск блокировок WAF",
        "severity": "medium",
        "kind": "threshold",
        "attack": ["T1190"],
        "owasp": ["A03"],
        "description": (
            "WAF (ModSecurity или аналог) заблокировал больше 50 запросов "
            "за 10 минут. Признак активной атаки или ложной сработки правил WAF."
        ),
        "sigma": """title: WAF blocked requests spike
id: 00000000-0000-0000-0000-000000000007
logsource: { product: waf, service: modsecurity }
detection:
  selection:
    event.outcome: blocked
  timeframe: 10m
  condition: selection | count() > 50
level: medium
""",
    },
    {
        "slug": "app-5xx-spike",
        "name": "Всплеск 5xx-ошибок приложения",
        "severity": "medium",
        "kind": "threshold",
        "attack": [],
        "owasp": [],
        "description": (
            "Доля 5xx-ответов на актив превышает 5% за 5 минут. "
            "Может быть и обычным инцидентом доступности, и следствием атаки."
        ),
        "sigma": """title: HTTP 5xx rate above threshold
id: 00000000-0000-0000-0000-000000000008
logsource: { product: web }
detection:
  errors:
    http.response.status_code: [500, 502, 503, 504]
  timeframe: 5m
  condition: errors | count() > 50
level: medium
""",
    },
    {
        "slug": "ua-missing",
        "name": "Запросы без User-Agent",
        "severity": "low",
        "kind": "simple",
        "attack": ["T1595"],
        "owasp": [],
        "description": (
            "Клиент не прислал User-Agent. Обычный браузер всегда шлёт UA, "
            "отсутствие — признак скрипта или примитивного сканера."
        ),
        "sigma": """title: Missing User-Agent header
id: 00000000-0000-0000-0000-000000000009
logsource: { product: web }
detection:
  selection:
    user_agent.original:
      - ''
      - '-'
  condition: selection
level: low
""",
    },
    {
        "slug": "tor-exit-access",
        "name": "Доступ с TOR exit-нод",
        "severity": "medium",
        "kind": "simple",
        "attack": ["T1090.003"],
        "owasp": [],
        "description": (
            "Запрос с IP, присутствующего в табличном списке TOR exit-нод. "
            "Список обновляется по расписанию."
        ),
        "sigma": """title: Access from TOR exit nodes
id: 00000000-0000-0000-0000-000000000010
logsource: { product: web }
detection:
  selection:
    source.ip|in_list: 'tor_exit_nodes'
  condition: selection
level: medium
tags:
  - attack.t1090.003
""",
    },
    {
        "slug": "api-abuse",
        "name": "Аномальная частота запросов к API",
        "severity": "medium",
        "kind": "threshold",
        "attack": ["T1499"],
        "owasp": ["A04"],
        "description": (
            "Более 300 запросов к /api/* от одного IP за 1 минуту. "
            "Используется для обнаружения abuse публичных API."
        ),
        "sigma": """title: API abuse — high request rate
id: 00000000-0000-0000-0000-000000000011
logsource: { product: web }
detection:
  api:
    url.path|startswith: '/api/'
  timeframe: 1m
  condition: api | count() by source.ip > 300
level: medium
""",
    },
    {
        "slug": "new-asset-observed",
        "name": "Обнаружен новый актив",
        "severity": "low",
        "kind": "simple",
        "attack": [],
        "owasp": [],
        "description": (
            "В нормализованных событиях встретился ранее неизвестный хост, "
            "домен или учётная запись. Создаётся актив со статусом «Обнаружен», "
            "его нужно подтвердить в разделе «Активы»."
        ),
        "sigma": """title: New asset observed
id: 00000000-0000-0000-0000-000000000012
logsource: {}
detection:
  condition: asset.status = 'observed'
level: low
""",
    },
    {
        "slug": "ldap-fail-burst",
        "name": "Серия ошибок LDAP-аутентификации",
        "severity": "high",
        "kind": "threshold",
        "attack": ["T1110"],
        "owasp": ["A07"],
        "description": (
            "Больше 15 неудачных ответов LDAP за 2 минуты от одного источника. "
            "Признак подбора корпоративных учёток через LDAP."
        ),
        "sigma": """title: LDAP bind failures burst
id: 00000000-0000-0000-0000-000000000013
logsource: { product: auth, service: ldap }
detection:
  selection:
    event.outcome: failure
  timeframe: 2m
  condition: selection | count() by source.ip > 15
level: high
tags:
  - attack.t1110
""",
    },
    {
        "slug": "file-upload-exe",
        "name": "Загрузка исполняемого файла",
        "severity": "high",
        "kind": "simple",
        "attack": ["T1105"],
        "owasp": ["A08"],
        "description": (
            "POST с multipart-телом, где имя файла заканчивается на .exe, "
            ".bat, .ps1, .sh, .jsp, .php, или Content-Type — исполняемый."
        ),
        "sigma": """title: Executable file upload
id: 00000000-0000-0000-0000-000000000014
logsource: { product: web }
detection:
  v1:
    http.request.body.filename|endswith:
      - ".exe"
      - ".bat"
      - ".ps1"
      - ".sh"
      - ".jsp"
      - ".php"
  condition: v1
level: high
tags:
  - attack.t1105
""",
    },
    {
        "slug": "sudo-fail",
        "name": "Серия ошибок sudo",
        "severity": "medium",
        "kind": "threshold",
        "attack": ["T1548.003"],
        "owasp": [],
        "description": (
            "Более 5 неудачных sudo за 5 минут на одном хосте. "
            "Может быть попыткой эскалации привилегий."
        ),
        "sigma": """title: Sudo failures burst
id: 00000000-0000-0000-0000-000000000015
logsource: { product: linux, service: auth }
detection:
  selection:
    event.action: 'sudo'
    event.outcome: 'failure'
  timeframe: 5m
  condition: selection | count() by host.name > 5
level: medium
tags:
  - attack.t1548.003
""",
    },
]
