import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

# Если запущено из exe
if getattr(sys, 'frozen', False):
    BASE_DIR = Path(sys.executable).resolve().parent

SECRET_KEY = 'local-scanner-no-auth-needed'
DEBUG = True
ALLOWED_HOSTS = ['*']

INSTALLED_APPS = [
    'django.contrib.contenttypes',
    'django.contrib.staticfiles',
    'apps.scanning',
]

MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
]


ROOT_URLCONF = 'config.urls'

TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [BASE_DIR / 'templates'],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.debug',
                'django.template.context_processors.request',
                'apps.scanning.context_processors.global_stats',
            ],
        },
    },
]

WSGI_APPLICATION = 'config.wsgi.application'

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': BASE_DIR / 'data' / 'scanner.db',
    }
}

# Создать папку data если нет
(BASE_DIR / 'data').mkdir(exist_ok=True)

STATIC_URL = '/static/'
STATICFILES_DIRS = [BASE_DIR / 'static']

LOGS_DIR = BASE_DIR / 'logs'
TOOLS_DIR = BASE_DIR / 'tools'
LOGS_DIR.mkdir(exist_ok=True)
TOOLS_DIR.mkdir(exist_ok=True)

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'

LANGUAGE_CODE = 'ru-ru'
TIME_ZONE = 'Europe/Moscow'
USE_I18N = True
USE_TZ = True
