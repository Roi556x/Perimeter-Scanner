# -*- mode: python ; coding: utf-8 -*-

import os
BASE = os.path.abspath('.')

block_cipher = None

datas = [
    ('templates', 'templates'),
    ('static', 'static'),
]

hiddenimports = [
    # Django core
    'django.contrib.contenttypes',
    'django.contrib.staticfiles',
    'django.db.backends.sqlite3',
    'django.template.defaulttags',
    'django.template.defaultfilters',
    'django.template.loader_tags',
    'django.templatetags.static',
    'django.templatetags.i18n',

    # Наши приложения
    'apps.scanning',
    'apps.scanning.models',
    'apps.scanning.views',
    'apps.scanning.apps',
    'apps.scanning.urls',
    'apps.scanning.context_processors',
    'apps.scanning.task_runner',
    'apps.scanning.scan_executor',
    'apps.scanning.templatetags',
    'apps.scanning.templatetags.scanner_tags',
    'apps.reports',
    'apps.reports.views',
    'apps.reports.urls',
    'apps.reports.generators',
    'apps.targets',
    'apps.targets.validators',

    # Scanner engine
    'scanner_engine',
    'scanner_engine.base',
    'scanner_engine.nmap_scanner',
    'scanner_engine.masscan_scanner',
    'scanner_engine.whois_scanner',
    'scanner_engine.dns_scanner',
    'scanner_engine.headers_scanner',
    'scanner_engine.ssl_scanner',
    'scanner_engine.httpx_scanner',
    'scanner_engine.nikto_scanner',
    'scanner_engine.ffuf_scanner',
    'scanner_engine.sqlmap_scanner',
    'scanner_engine.hydra_scanner',
    'scanner_engine.scoring',

    # Config
    'config',
    'config.settings',
    'config.urls',
    'config.wsgi',

    # Зависимости
    'reportlab',
    'reportlab.lib.pagesizes',
    'reportlab.platypus',
    'reportlab.lib.styles',
    'reportlab.lib.enums',
    'reportlab.lib.colors',
    'reportlab.lib.units',
    'dns.resolver',
    'whois',
    'requests',
    'bs4',
    'lxml',
]

a = Analysis(
    ['launcher.py'],
    pathex=[BASE],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    excludes=['tkinter', 'matplotlib', 'numpy', 'scipy', 'torch'],
    noarchive=False,
    cipher=block_cipher,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='PerimeterScanner',
    debug=False,
    strip=False,
    upx=True,
    console=True,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    name='PerimeterScanner',
)
