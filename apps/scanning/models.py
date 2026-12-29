from django.db import models
from django.utils import timezone


class Target(models.Model):
    TYPE_CHOICES = [
        ('ip', 'IP адрес'),
        ('domain', 'Домен'),
        ('network', 'Подсеть'),
        ('url', 'URL'),
    ]
    name = models.CharField(max_length=255)
    address = models.CharField(max_length=500, unique=True)
    target_type = models.CharField(max_length=20, choices=TYPE_CHOICES, default='domain')
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.address

    class Meta:
        ordering = ['-created_at']


class TargetGroup(models.Model):
    name = models.CharField(max_length=255)
    description = models.TextField(blank=True, default='')
    targets = models.ManyToManyField(Target, related_name='groups', blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return self.name

    class Meta:
        ordering = ['-created_at']


class Scan(models.Model):
    STATUS_CHOICES = [
        ('pending', 'Ожидает'),
        ('running', 'Выполняется'),
        ('completed', 'Завершён'),
        ('failed', 'Ошибка'),
        ('cancelled', 'Отменён'),
    ]
    PROFILE_CHOICES = [
        ('safe', 'Безопасный'),
        ('standard', 'Стандартный'),
        ('deep', 'Глубокий'),
    ]

    target = models.ForeignKey(Target, on_delete=models.CASCADE, related_name='scans')
    profile = models.CharField(max_length=20, choices=PROFILE_CHOICES, default='standard')
    # Ссылка на кастомный профиль (может быть null для встроенных)
    custom_profile = models.ForeignKey(
        'CustomProfile', on_delete=models.SET_NULL,
        null=True, blank=True, related_name='scans'
    )
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    progress = models.IntegerField(default=0)
    current_step = models.CharField(max_length=100, blank=True, default='')
    risk_level = models.CharField(max_length=20, default='UNKNOWN')
    summary = models.JSONField(null=True, blank=True)
    
    ai_report = models.TextField(blank=True, default='', verbose_name="ИИ-отчет")

    
    error_message = models.TextField(blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    completed_at = models.DateTimeField(null=True, blank=True)

    def __str__(self):
        return f"Scan #{self.id} — {self.target}"

    @property
    def duration_display(self):
        if self.started_at and self.completed_at:
            delta = self.completed_at - self.started_at
            total = int(delta.total_seconds())
            minutes, seconds = divmod(total, 60)
            if minutes:
                return f"{minutes}м {seconds}с"
            return f"{seconds}с"
        return "—"

    class Meta:
        ordering = ['-created_at']


class ScanResult(models.Model):
    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name='results')
    scanner_name = models.CharField(max_length=100)
    raw_output = models.TextField(blank=True, default='')
    return_code = models.IntegerField(default=0)
    duration = models.DurationField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.scanner_name} — Scan #{self.scan_id}"


class Vulnerability(models.Model):
    SEVERITY_CHOICES = [
        ('critical', 'Critical'),
        ('high', 'High'),
        ('medium', 'Medium'),
        ('low', 'Low'),
        ('info', 'Info'),
    ]



    scan = models.ForeignKey(Scan, on_delete=models.CASCADE, related_name='vulnerabilities')
    scanner = models.CharField(max_length=100)
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES, default='info')
    severity_score = models.FloatField(default=0)
    title = models.CharField(max_length=500)
    description = models.TextField(blank=True, default='')
    target = models.CharField(max_length=500, blank=True, default='')
    port = models.IntegerField(null=True, blank=True)
    evidence = models.TextField(blank=True, default='')
    recommendation = models.TextField(blank=True, default='')
    references = models.JSONField(default=list, blank=True)
    is_false_positive = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"[{self.severity}] {self.title}"

    class Meta:
        ordering = ['-severity_score', '-created_at']

class CustomProfile(models.Model):
    """Кастомный профиль сканирования."""
    name = models.CharField(max_length=100, unique=True)
    description = models.TextField(blank=True, default='')
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    # Какие сканеры включены (JSON)
    # Формат: {"nmap": true, "masscan": false, "whois": true, ...}
    enabled_scanners = models.JSONField(default=dict)

    # Аргументы для каждого сканера (JSON)
    # Формат: {"nmap": "-sV -sC -T4 --top-ports 1000", "hydra": "-L users.txt -P pass.txt", ...}
    scanner_args = models.JSONField(default=dict)

    def __str__(self):
        return self.name

    def get_enabled_scanner_names(self):
        """Список включённых сканеров."""
        return [name for name, enabled in self.enabled_scanners.items() if enabled]

    class Meta:
        ordering = ['-created_at']


# Дефолтные аргументы для каждого сканера
SCANNER_DEFAULTS = {
    'whois': {
        'label': 'WHOIS',
        'description': 'Информация о домене',
        'binary': None,
        'default_args': '',
        'has_args': False,
    },
    'dns': {
        'label': 'DNS разведка',
        'description': 'DNS записи, SPF, DMARC',
        'binary': None,
        'default_args': '',
        'has_args': False,
    },
    'nmap': {
        'label': 'Nmap',
        'description': 'Сканирование портов и сервисов',
        'binary': 'nmap',
        'default_args': '-sV -sC -T4 --top-ports 1000',
        'has_args': True,
    },
    'masscan': {
        'label': 'Masscan',
        'description': 'Быстрое сканирование портов',
        'binary': 'masscan',
        'default_args': '-p 1-10000 --rate 500 --wait 3',
        'has_args': True,
    },
    'headers': {
        'label': 'HTTP Headers',
        'description': 'Проверка заголовков безопасности',
        'binary': None,
        'default_args': '',
        'has_args': False,
    },
    'ssl': {
        'label': 'SSL/TLS',
        'description': 'Проверка сертификата и протоколов',
        'binary': None,
        'default_args': '',
        'has_args': False,
    },
    'httpx': {
        'label': 'httpx',
        'description': 'Обнаружение технологий',
        'binary': 'httpx',
        'default_args': '-status-code -title -tech-detect -follow-redirects',
        'has_args': True,
    },
    'nikto': {
        'label': 'Nikto',
        'description': 'Сканирование веб-уязвимостей',
        'binary': 'nikto',
        'default_args': '-Format csv -nointeractive -maxtime 120s',
        'has_args': True,
    },
    'ffuf': {
        'label': 'ffuf',
        'description': 'Перебор директорий и файлов',
        'binary': 'ffuf',
        'default_args': '-mc 200,201,301,302,403 -t 20 -timeout 10',
        'has_args': True,
    },
    'sqlmap': {
        'label': 'SQLMap',
        'description': 'Поиск SQL инъекций',
        'binary': 'sqlmap',
        'default_args': '--batch --level=1 --risk=1 --timeout=15 --retries=1 --crawl=2 --forms --smart',
        'has_args': True,
    },
    'hydra': {
        'label': 'Hydra',
        'description': 'Проверка слабых паролей',
        'binary': 'hydra',
        'default_args': '-t 4 -f -I',
        'has_args': True,
    },
}

