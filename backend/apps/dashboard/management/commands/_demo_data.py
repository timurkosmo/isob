# ИСОБ - Информационная система обеспечения безопасности.
# Разработано в ООО "ВИС центр" (https://vis.center) - ИТ-интегратор.
# Все права защищены.

"""Константы демо-данных: реальные активы компаний группы ВИС.

Структура:
    GROUPS[org_slug] = [(group_slug, group_name, color), ...]
    ASSETS[org_slug] = [(name, kind, env, crit, domains, owner, group_slug, tags), ...]
"""

GROUPS = {
    "vis_center": [
        ("mon",       "Мониторинг и разработка", "amber"),
        ("portal",    "Корпоративный портал",     "blue"),
        ("sites",     "Публичные сайты",          "emerald"),
        ("visgpt",    "Платформа VisGPT",         "violet"),
        ("ai",        "Платформа AI",             "sky"),
        ("connect",   "Платформа Connect",        "rose"),
        ("servers",   "Серверы",                  "slate"),
        ("network",   "Сеть и периферия",         "stone"),
        ("workstations", "Рабочие станции",       "zinc"),
    ],
    "vis_protect": [
        ("ops",       "Операционные системы",     "slate"),
        ("sec",       "Инструменты ИБ",           "red"),
        ("corp",      "Корпоративные сервисы",    "blue"),
    ],
}

# Активы для «ВИС ЦЕНТР»
ASSETS_VIS_CENTER = [
    # mon
    ("Zabbix",      "service", "prod", 4, ["zabbix.vis.center"],  "ИТ",        "mon", ["monitoring"]),
    ("GitLab",      "service", "prod", 5, ["git.vis.center"],     "Разработка","mon", ["dev","ci"]),
    ("SonarQube",   "service", "prod", 3, ["sonar.vis.center"],   "Разработка","mon", ["dev","quality"]),
    ("OWASP ZAP",   "service", "prod", 4, ["zap.vis.center"],     "ИБ",        "mon", ["security","scanner"]),
    ("Monitor",     "site",    "prod", 2, ["monitor.vis.center"], "Маркетинг", "mon", ["public"]),

    # portal
    ("Корпоративный портал", "site", "prod", 5, ["portal.vis.center"], "ИТ", "portal", ["internal","prod"]),

    # sites
    ("vis.center",        "site", "prod", 4, ["vis.center"],        "Маркетинг", "sites", ["public","landing"]),
    ("robotics",          "site", "prod", 3, ["robotics.vis.center"], "Маркетинг","sites", ["public"]),
    ("enterprise",        "site", "prod", 3, ["enterprise.vis.center"], "Маркетинг","sites", ["public"]),
    ("erp",               "site", "prod", 3, ["erp.vis.center"],    "Маркетинг", "sites", ["public"]),
    ("academy",           "site", "prod", 3, ["academy.vis.center"],"Маркетинг", "sites", ["public"]),

    # visgpt
    ("VisGPT",         "platform","prod", 5, ["gpt.vis.center"],              "VisGPT", "visgpt", ["product","ai"]),
    ("VisGPT core",    "platform","prod", 5, ["core.gpt.vis.center"],         "VisGPT", "visgpt", ["product","ai","backend"]),
    ("VisGPT API",     "platform","prod", 5, ["api.gpt.vis.center"],          "VisGPT", "visgpt", ["product","ai","api"]),
    ("VisGPT preview", "platform","sbox", 2, ["preview.sbox.gpt.vis.center"], "VisGPT", "visgpt", ["sandbox"]),
    ("VisGPT widget",  "platform","prod", 3, ["widget.gpt.vis.center"],       "VisGPT", "visgpt", ["product"]),
    ("max.api.gpt",    "service", "prod", 4, ["max.api.gpt.vis.center"],      "VisGPT", "visgpt", ["integration","messenger"]),
    ("api-public.gpt", "service", "prod", 4, ["api-public.gpt.vis.center"],   "VisGPT", "visgpt", ["public","api"]),

    # ai
    ("admin.ai",  "site",    "prod", 4, ["admin.ai.vis.center"], "AI", "ai", ["admin"]),
    ("ai.vis",    "site",    "prod", 4, ["ai.vis.center"],       "AI", "ai", ["product"]),
    ("api.ai",    "service", "prod", 5, ["api.ai.vis.center"],   "AI", "ai", ["api"]),
    ("docs.ai",   "site",    "prod", 2, ["docs.ai.vis.center"],  "AI", "ai", ["docs","public"]),

    # connect
    ("api.site.connect",    "service", "prod", 4, ["api.site.connect.vis.center"],   "Connect", "connect", ["api"]),
    ("admin.site.connect",  "site",    "prod", 3, ["admin.site.connect.vis.center"], "Connect", "connect", ["admin"]),
    ("connect",             "site",    "prod", 4, ["connect.vis.center"],            "Connect", "connect", ["product"]),
    ("Корпоративный мессенджер", "platform", "prod", 5, ["app.connect.vis.center"],  "Connect", "connect", ["product","messenger"]),

    # servers
    ("Cassiopeia", "host", "prod", 5, [], "ИТ", "servers", ["server"]),
    ("Orion",      "host", "prod", 5, [], "ИТ", "servers", ["server"]),
    ("Gidra",      "host", "prod", 5, [], "ИТ", "servers", ["server"]),
    ("Sirius",     "host", "prod", 5, [], "ИТ", "servers", ["server"]),
    ("Pegasus",    "host", "prod", 5, [], "ИТ", "servers", ["server"]),
    ("Andromeda",  "host", "prod", 5, [], "ИТ", "servers", ["server"]),
    ("VPN-1",      "host", "prod", 5, [], "ИБ", "servers", ["vpn","closed-contour"]),
    ("VPN-2",      "host", "prod", 5, [], "ИБ", "servers", ["vpn","closed-contour"]),

    # network
    ("Принтер офис", "printer", "prod", 1, [], "ИТ", "network", ["lan","office"]),
]
# ПК-офис №1 ... №30
for i in range(1, 31):
    ASSETS_VIS_CENTER.append(
        (f"ПК-офис №{i}", "workstation", "prod", 1, [], "ИТ", "workstations", ["office","lan"]))

# Активы для «ВИС ПРОТЕКТ» (компания небольшая, 10 активов)
ASSETS_VIS_PROTECT = [
    ("mail",         "service", "prod", 5, ["mail.protect.vis.center"],    "ИТ",  "corp", ["email","corp"]),
    ("Корпоративный портал", "site", "prod", 5, ["portal.protect.vis.center"], "ИТ", "corp", ["internal"]),
    ("protect.vis.center", "site", "prod", 3, ["protect.vis.center"],      "Маркетинг", "corp", ["public"]),
    ("Zabbix",       "service", "prod", 4, ["zabbix.protect.vis.center"],  "ИТ",  "sec", ["monitoring"]),
    ("Wazuh",        "service", "prod", 4, ["wazuh.protect.vis.center"],   "ИБ",  "sec", ["siem","security"]),
    ("GitLab",       "service", "prod", 4, ["git.protect.vis.center"],     "Разработка", "corp", ["dev","ci"]),
    ("Antares",      "host",    "prod", 5, [],                              "ИТ",  "ops", ["server"]),
    ("Vega",         "host",    "prod", 5, [],                              "ИТ",  "ops", ["server"]),
    ("Capella",      "host",    "prod", 4, [],                              "ИТ",  "ops", ["server"]),
    ("ПК админ",     "workstation", "prod", 2, [],                         "ИТ",  "ops", ["office"]),
]

ASSETS = {
    "vis_center":  ASSETS_VIS_CENTER,
    "vis_protect": ASSETS_VIS_PROTECT,
}

SOURCE_TYPES = ["nginx_access", "nginx_error", "app_json",
                "auth_service", "waf_modsecurity", "syslog"]

RULES = [
    ("web-bruteforce",         "Подбор пароля",                 "high",     ["T1110"], ["A07"]),
    ("web-sqli",               "Признаки SQL-инъекции",         "critical", ["T1190"], ["A03"]),
    ("web-xss",                "Признаки XSS",                  "high",     ["T1059"], ["A03"]),
    ("web-scan-404",           "Сканирование путей",            "medium",   ["T1595"], []),
    ("auth-impossible-travel", "Невозможные перемещения",       "high",     ["T1078"], ["A07"]),
    ("admin-off-hours",        "Админ-вход вне рабочих часов",  "medium",   ["T1078"], ["A07"]),
    ("waf-blocked-spike",      "Всплеск блокировок WAF",        "medium",   ["T1190"], ["A03"]),
    ("app-5xx-spike",          "Всплеск 5xx",                   "medium",   [],        []),
    ("ua-missing",             "Отсутствие User-Agent",         "low",      ["T1595"], []),
    ("tor-exit-access",        "Доступ с TOR exit-нод",         "medium",   ["T1090"], []),
    ("api-abuse",              "Аномальная частота API",        "medium",   ["T1499"], ["A04"]),
    ("new-asset-observed",     "Обнаружен новый хост",          "low",      [],        []),
    ("ldap-fail-burst",        "Серия ошибок LDAP",             "high",     ["T1110"], ["A07"]),
    ("file-upload-exe",        "Загрузка исполняемого файла",   "high",     ["T1105"], ["A08"]),
    ("sudo-fail",              "Серия ошибок sudo",             "medium",   ["T1548"], []),
]

INCIDENT_TITLES = [
    "Подбор пароля к admin-панели",
    "Признаки SQL-инъекции в api.gpt",
    "Сканирование путей на vis.center",
    "Всплеск 5xx на api.ai",
    "Админ-вход вне рабочих часов",
    "Попытка загрузки файла в connect",
    "Серия ошибок LDAP",
    "Доступ из TOR к preview.sbox",
]

PATHS = ["/", "/login", "/admin", "/api/v1/pay", "/api/v1/users",
         "/wp-login.php", "/.env", "/robots.txt", "/static/app.js",
         "/api/v1/orders", "/api/v1/products", "/health"]
METHODS = ["GET","GET","GET","POST","GET","POST","PUT","DELETE"]
STATUSES = [200,200,200,302,404,401,403,500,502]
USER_AGENTS = ["Mozilla/5.0","curl/8.1.2","sqlmap/1.7.11",
               "python-requests/2.31","","Googlebot/2.1"]
COUNTRIES = ["RU","DE","US","CN","IR","NL","FR","BR"]

# Пользователи: один набор для обеих компаний, email зависит от домена.
DEMO_USERS_VIS_CENTER = [
    ("analyst_vc",  "Иван",   "Сергеев", "analyst", "ivan.sergeev"),
    ("analyst2_vc", "Ольга",  "Орлова",  "analyst", "olga.orlova"),
    ("viewer_vc",   "Петр",   "Иванов",  "viewer",  "petr.ivanov"),
    ("admin_vc",    "Мария",  "Ким",     "admin",   "maria.kim"),
]
DEMO_USERS_VIS_PROTECT = [
    ("analyst_vp",  "Дмитрий", "Белов",  "analyst", "dmitry.belov"),
    ("viewer_vp",   "Анна",    "Серова", "viewer",  "anna.serova"),
    ("admin_vp",    "Сергей",  "Нечаев", "admin",   "sergey.nechaev"),
]

DEMO_USERS = {
    "vis_center":  (DEMO_USERS_VIS_CENTER,  "vis.center"),
    "vis_protect": (DEMO_USERS_VIS_PROTECT, "protect.vis.center"),
}
