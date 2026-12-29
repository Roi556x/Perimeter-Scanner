"""
Выполнение скана — вызывается из task_runner в отдельном потоке.
Сканеры связаны в пайплайн: результаты предыдущих передаются следующим.
"""

import traceback
from django.utils import timezone


def execute_scan(scan_id):
    """Главная функция выполнения скана."""
    from apps.scanning.models import Scan, ScanResult, Vulnerability
    from scanner_engine import get_scanners_for_profile, SCANNER_LABELS

    scan = Scan.objects.select_related('target', 'custom_profile').get(id=scan_id)
    scan.status = 'running'
    scan.started_at = timezone.now()
    scan.progress = 0
    scan.save(update_fields=['status', 'started_at', 'progress'])

    target = scan.target.address
    profile = scan.profile
    custom_profile = scan.custom_profile

    scanners = get_scanners_for_profile(profile, custom_profile)
    total_steps = len(scanners)

    # Аргументы: профиль + кастомные
    from scanner_engine import get_profile_args
    profile_args = get_profile_args(profile)

    custom_args = {}
    if custom_profile:
        custom_args = custom_profile.scanner_args or {}

    # Кастомные перезаписывают профильные
    scanner_args = {**profile_args, **custom_args}

    # ═══ Общий контекст пайплайна ═══
    # Каждый сканер может читать и дополнять этот контекст
    pipeline_context = {
        'target': target,
        'open_ports': [],           # Список открытых портов: [{'port': 80, 'service': 'http', 'product': '...'}]
        'web_ports': [],            # HTTP-порты: [8000, 8080, 80]
        'ssl_ports': [],            # HTTPS/SSL порты: [443, 8443]
        'web_urls': [],             # Найденные URL: ['http://127.0.0.1:8000']
        'discovered_urls': [],      # URL найденные ffuf/crawl
        'technologies': [],         # Обнаруженные технологии
        'os_info': '',              # Информация об ОС
    }

    for i, scanner_cls in enumerate(scanners):
        # Проверка отмены
        from .task_runner import is_cancelled
        if is_cancelled(scan_id):
            scan.status = 'failed'
            scan.current_step = 'Отменён пользователем'
            scan.completed_at = timezone.now()
            scan.save(update_fields=['status', 'current_step', 'completed_at'])
            _update_summary(scan)
            return

        scanner_name = scanner_cls.name
        scanner_label = SCANNER_LABELS.get(scanner_name, scanner_name)
        scan.current_step = f'{scanner_name}|{scanner_label}'
        scan.progress = int((i / total_steps) * 100)
        scan.save(update_fields=['current_step', 'progress'])

        step_start = timezone.now()
        return_code = 0
        raw_output = ''
        found_vulns = []

        try:
            scanner = scanner_cls(target=target, profile=profile)
            if scanner_name in scanner_args:
                scanner.custom_args = scanner_args[scanner_name]

            # Передать контекст пайплайна
            scanner.pipeline_context = pipeline_context

            # Пропустить если инструмент не установлен
            if hasattr(scanner, 'binary') and scanner.binary and not scanner.is_available():
                return_code = -2
                raw_output = f'Инструмент {scanner_name} не установлен — пропущен'
            else:
                scanner_result = scanner.run()
                raw_output = scanner_result.get('raw_output', '')
                found_vulns = scanner_result.get('vulnerabilities', [])

                # Обновить контекст из результатов сканера
                if 'open_ports' in scanner_result:
                    for port_info in scanner_result['open_ports']:
                        if port_info not in pipeline_context['open_ports']:
                            pipeline_context['open_ports'].append(port_info)
                if 'web_ports' in scanner_result:
                    for p in scanner_result['web_ports']:
                        if p not in pipeline_context['web_ports']:
                            pipeline_context['web_ports'].append(p)
                if 'ssl_ports' in scanner_result:
                    for p in scanner_result['ssl_ports']:
                        if p not in pipeline_context['ssl_ports']:
                            pipeline_context['ssl_ports'].append(p)
                if 'web_urls' in scanner_result:
                    for u in scanner_result['web_urls']:
                        if u not in pipeline_context['web_urls']:
                            pipeline_context['web_urls'].append(u)
                if 'discovered_urls' in scanner_result:
                    for u in scanner_result['discovered_urls']:
                        if u not in pipeline_context['discovered_urls']:
                            pipeline_context['discovered_urls'].append(u)
                if 'technologies' in scanner_result:
                    for t in scanner_result['technologies']:
                        if t not in pipeline_context['technologies']:
                            pipeline_context['technologies'].append(t)
                if 'os_info' in scanner_result and scanner_result['os_info']:
                    pipeline_context['os_info'] = scanner_result['os_info']

        except FileNotFoundError as e:
            return_code = -2
            raw_output = f'Инструмент не найден: {e}'
        except Exception as e:
            return_code = -1
            raw_output = f'Ошибка: {str(e)}\n{traceback.format_exc()}'

        step_end = timezone.now()
        duration = step_end - step_start

        ScanResult.objects.create(
            scan=scan,
            scanner_name=scanner_name,
            raw_output=raw_output[:50000],
            return_code=return_code,
            duration=duration,
        )

        for vuln_data in found_vulns:
            Vulnerability.objects.create(
                scan=scan,
                scanner=scanner_name,
                severity=vuln_data.get('severity', 'info'),
                severity_score=_severity_to_score(vuln_data.get('severity', 'info')),
                title=vuln_data.get('title', 'Unknown')[:500],
                description=vuln_data.get('description', '')[:5000],
                target=vuln_data.get('target', target)[:500],
                port=vuln_data.get('port'),
                evidence=vuln_data.get('evidence', '')[:5000],
                recommendation=vuln_data.get('recommendation', '')[:2000],
                references=vuln_data.get('references', []),
            )

    scan.status = 'completed'
    scan.progress = 100
    scan.current_step = ''
    scan.completed_at = timezone.now()
    scan.save(update_fields=['status', 'progress', 'current_step', 'completed_at'])

    _update_summary(scan)


def _severity_to_score(severity):
    return {
        'critical': 10, 'high': 8, 'medium': 5, 'low': 2, 'info': 0,
    }.get(severity, 0)


def _update_summary(scan):
    vulns = scan.vulnerabilities.filter(is_false_positive=False)
    counts = {}
    for sev in ['critical', 'high', 'medium', 'low', 'info']:
        counts[sev] = vulns.filter(severity=sev).count()

    total = vulns.count()

    open_ports = 0
    for r in scan.results.all():
        if r.scanner_name in ('nmap', 'masscan'):
            open_ports += r.raw_output.count(' open ')

    if counts['critical'] > 0:
        risk = 'CRITICAL'
    elif counts['high'] > 0:
        risk = 'HIGH'
    elif counts['medium'] > 0:
        risk = 'MEDIUM'
    elif counts['low'] > 0:
        risk = 'LOW'
    else:
        risk = 'SAFE'

    scan.summary = {
        'total_vulnerabilities': total,
        'severity_counts': counts,
        'total_open_ports': open_ports,
    }
    scan.risk_level = risk
    scan.save(update_fields=['summary', 'risk_level'])