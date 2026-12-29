"""
Реестр сканеров по профилям.
safe = Безопасный, standard = Стандартный, deep = Глубокий.
"""

SCANNER_LABELS = {
    'whois': 'WHOIS-запрос',
    'dns': 'DNS-разведка',
    'nmap': 'Сканирование портов',
    'masscan': 'Быстрое сканирование портов',
    'headers': 'Анализ HTTP-заголовков',
    'ssl': 'Проверка SSL/TLS',
    'httpx': 'HTTP-зондирование',
    'nikto': 'Поиск веб-уязвимостей',
    'ffuf': 'Перебор директорий',
    'sqlmap': 'Проверка SQL-инъекций',
    'hydra': 'Брутфорс аутентификации',
}

# ═══════════════════════════════════════════════════════════════════
#  ПРОФИЛИ СКАНИРОВАНИЯ
#
#  safe     — Пассивная разведка. Без сканирования портов.
#             Только WHOIS, DNS, заголовки стандартных портов, SSL.
#             ~30 секунд. Безопасно для продакшена.
#
#  standard — Активное сканирование. Nmap top-1000 портов.
#             Анализ заголовков, SSL, HTTP-зондирование, Nikto.
#             Все инструменты используют порты найденные Nmap.
#             ~3-5 минут.
#
#  deep     — Полный аудит. Все 65535 портов. NSE-скрипты.
#             Перебор директорий, SQL-инъекции, брутфорс паролей.
#             ~15-30 минут. Может вызвать срабатывание IDS/WAF.
# ═══════════════════════════════════════════════════════════════════

PROFILE_SETTINGS = {
    # ─── БЕЗОПАСНЫЙ ─────────────────────────────────────────────
    'safe': {
        'description': 'Пассивная разведка — без сканирования портов',
        'scanners': ['whois', 'dns', 'headers', 'ssl'],
        'args': {},
    },

    # ─── СТАНДАРТНЫЙ ────────────────────────────────────────────
    'standard': {
        'description': 'Сканирование портов + веб-анализ',
        'scanners': ['whois', 'dns', 'nmap', 'headers', 'ssl', 'httpx', 'nikto'],
        'args': {
            'nmap': '-Pn -sV -sC -T3 --top-ports 1000',
            'nikto': '-Format csv -nointeractive -maxtime 120s',
            'httpx': '-status-code -title -tech-detect -follow-redirects',
        },
    },

    # ─── ГЛУБОКИЙ ───────────────────────────────────────────────
    'deep': {
        'description': 'Полный аудит — все порты, все инструменты',
        'scanners': [
            'whois', 'dns', 'nmap', 'masscan',
            'headers', 'ssl', 'httpx', 'nikto',
            'ffuf', 'sqlmap', 'hydra',
        ],
        'args': {
            'nmap': '-Pn -sV -sC -A -T4 -p-',
            'masscan': '-p1-65535 --rate=1000',
            'nikto': '-Format csv -nointeractive -maxtime 300s -Tuning x',
            'httpx': '-status-code -title -tech-detect -follow-redirects',
            'ffuf': '-mc 200,201,301,302,403 -t 20 -timeout 10',
            'sqlmap': '--batch --level=3 --risk=2 --timeout=20 --forms --smart --crawl=2',
            'hydra': '-t 4 -f',
        },
    },
}


def get_scanner_class(name):
    """Получить класс сканера по имени."""
    from .nmap_scanner import NmapScanner
    from .masscan_scanner import MasscanScanner
    from .whois_scanner import WhoisScanner
    from .dns_scanner import DnsScanner
    from .headers_scanner import HeadersScanner
    from .ssl_scanner import SslScanner
    from .httpx_scanner import HttpxScanner
    from .nikto_scanner import NiktoScanner
    from .ffuf_scanner import FfufScanner
    from .sqlmap_scanner import SqlmapScanner
    from .hydra_scanner import HydraScanner

    registry = {
        'whois': WhoisScanner,
        'dns': DnsScanner,
        'nmap': NmapScanner,
        'masscan': MasscanScanner,
        'headers': HeadersScanner,
        'ssl': SslScanner,
        'httpx': HttpxScanner,
        'nikto': NiktoScanner,
        'ffuf': FfufScanner,
        'sqlmap': SqlmapScanner,
        'hydra': HydraScanner,
    }
    return registry.get(name)


def get_scanners_for_profile(profile, custom_profile=None):
    """Вернуть список классов сканеров для профиля."""

    # Кастомный профиль
    if custom_profile:
        scanners = []
        for name in custom_profile.get_enabled_scanner_names():
            cls = get_scanner_class(name)
            if cls:
                scanners.append(cls)
        return scanners

    # Стандартный профиль — ключ ДОЛЖЕН совпадать с БД (safe/standard/deep)
    settings = PROFILE_SETTINGS.get(profile)
    if not settings:
        print(f"[!] Неизвестный профиль '{profile}', fallback → standard")
        settings = PROFILE_SETTINGS['standard']

    scanners = []
    for name in settings['scanners']:
        cls = get_scanner_class(name)
        if cls:
            scanners.append(cls)
    return scanners


def get_profile_args(profile):
    """Получить аргументы сканеров для профиля."""
    settings = PROFILE_SETTINGS.get(profile, PROFILE_SETTINGS['standard'])
    return settings.get('args', {})


def get_profile_description(profile):
    """Получить описание профиля."""
    settings = PROFILE_SETTINGS.get(profile, PROFILE_SETTINGS['standard'])
    return settings.get('description', '')