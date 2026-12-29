import json as json_lib
import shutil
from django.shortcuts import render, get_object_or_404, redirect
from django.views import View
from django.http import JsonResponse
from django.db.models import Count, Q
from django.utils import timezone
from datetime import timedelta
from django.db.models.functions import TruncDate
from openai import OpenAI
from django.views.decorators.csrf import csrf_exempt

# Импорт для MITRE ATT&CK
from mitreattack.stix20 import MitreAttackData

from .models import Scan, ScanResult, Vulnerability, Target, CustomProfile, SCANNER_DEFAULTS


class DashboardView(View):
    def get(self, request):
        scans = Scan.objects.select_related('target', 'custom_profile').order_by('-created_at')[:20]
        total_scans = Scan.objects.count()
        running = Scan.objects.filter(status='running').count()

        vulns_qs = Vulnerability.objects.filter(is_false_positive=False)
        crit = vulns_qs.filter(severity='critical').count()
        high = vulns_qs.filter(severity='high').count()
        medium = vulns_qs.filter(severity='medium').count()
        low = vulns_qs.filter(severity='low').count()

        severity_labels = json_lib.dumps(['Critical', 'High', 'Medium', 'Low'])
        severity_data = json_lib.dumps([crit, high, medium, low])

        cutoff = timezone.now() - timedelta(days=14)
        try:
            trend = list(
                Vulnerability.objects
                .filter(created_at__gte=cutoff, is_false_positive=False)
                .annotate(date=TruncDate('created_at'))
                .values('date')
                .annotate(count=Count('id'))
                .order_by('date')
            )
            trend_labels = json_lib.dumps([t['date'].strftime('%d.%m') for t in trend])
            trend_data = json_lib.dumps([t['count'] for t in trend])
        except Exception:
            trend_labels = '[]'
            trend_data = '[]'

        return render(request, 'dashboard.html', {
            'scans': scans,
            'total_scans': total_scans,
            'running': running,
            'crit': crit,
            'high': high,
            'medium': medium,
            'low': low,
            'targets_count': Target.objects.count(),
            'severity_labels': severity_labels,
            'severity_data': severity_data,
            'trend_labels': trend_labels,
            'trend_data': trend_data,
        })


class ScanCreateView(View):
    def get(self, request):
        targets = Target.objects.all()
        custom_profiles = CustomProfile.objects.filter(is_active=True)
        preselect_target = request.GET.get('target_id', '')
        return render(request, 'scan_create.html', {
            'targets': targets,
            'custom_profiles': custom_profiles,
            'preselect_target': preselect_target,
        })

    def post(self, request):
        target_id = request.POST.get('target_id')
        new_target = request.POST.get('new_target', '').strip()
        profile = request.POST.get('profile', 'standard')
        custom_profile_id = request.POST.get('custom_profile_id')

        # Определить цель
        if new_target:
            from apps.targets.validators import validate_target
            result = validate_target(new_target)
            if result['valid']:
                target, _ = Target.objects.get_or_create(
                    address=result['normalized'],
                    defaults={
                        'name': result['normalized'],
                        'target_type': result['type'],
                    },
                )
            else:
                targets = Target.objects.all()
                custom_profiles = CustomProfile.objects.filter(is_active=True)
                return render(request, 'scan_create.html', {
                    'targets': targets,
                    'custom_profiles': custom_profiles,
                    'error': result['error'],
                })
        elif target_id:
            target = get_object_or_404(Target, id=target_id)
        else:
            targets = Target.objects.all()
            custom_profiles = CustomProfile.objects.filter(is_active=True)
            return render(request, 'scan_create.html', {
                'targets': targets,
                'custom_profiles': custom_profiles,
                'error': 'Выберите цель или введите новую',
            })

        # Создать скан
        custom_profile = None
        if profile == 'custom' and custom_profile_id:
            custom_profile = get_object_or_404(CustomProfile, id=custom_profile_id)

        scan = Scan.objects.create(
            target=target,
            profile=profile if profile != 'custom' else 'standard',
            custom_profile=custom_profile,
        )

        from .task_runner import submit_scan
        from .scan_executor import execute_scan
        submit_scan(scan.id, execute_scan)

        return redirect('scan_detail', scan_id=scan.id)

class ScanListView(View):
    def get(self, request):
        qs = Scan.objects.select_related('target', 'custom_profile').order_by('-created_at')

        # Фильтры
        status = request.GET.get('status')
        profile = request.GET.get('profile')
        search = request.GET.get('q', '').strip()

        if status:
            qs = qs.filter(status=status)
        if profile:
            qs = qs.filter(profile=profile)
        if search:
            qs = qs.filter(target__address__icontains=search)

        # Статистика
        total = qs.count()
        stats = {
            'completed': Scan.objects.filter(status='completed').count(),
            'running': Scan.objects.filter(status='running').count(),
            'pending': Scan.objects.filter(status='pending').count(),
            'failed': Scan.objects.filter(status='failed').count(),
        }

        return render(request, 'scan_list.html', {
            'scans': qs[:100],
            'total': total,
            'stats': stats,
            'status': status,
            'profile': profile,
            'search': search,
        })

class ScanDetailView(View):
    def get(self, request, scan_id):
        scan = get_object_or_404(
            Scan.objects.select_related('target', 'custom_profile'),
            id=scan_id,
        )
        steps = ScanResult.objects.filter(scan=scan)
        vulns = Vulnerability.objects.filter(
            scan=scan, is_false_positive=False
        ).order_by('-severity_score')
        sev_counts = {}
        if scan.summary:
            sev_counts = scan.summary.get('severity_counts', {})

        return render(request, 'scan_detail.html', {
            'scan': scan,
            'steps': steps,
            'vulns': vulns,
            'vulns_count': vulns.count(),
            'sev_counts': sev_counts,
        })

class ScanProgressAPI(View):
    def get(self, request, scan_id):
        scan = get_object_or_404(Scan, id=scan_id)

        # Шаги
        steps = []
        for step in ScanResult.objects.filter(scan=scan).order_by('id'):
            steps.append({
                'scanner_name': step.scanner_name,
                'return_code': step.return_code,
                'duration': round(step.duration.total_seconds(), 1) if step.duration else None,
                'raw_output': step.raw_output[:10000] if step.raw_output else '',
            })

        # Уязвимости
        vulns = []
        for v in Vulnerability.objects.filter(scan=scan, is_false_positive=False).order_by('-severity_score'):
            vulns.append({
                'id': v.id,
                'severity': v.severity,
                'title': v.title[:60],
                'target': v.target[:25],
                'port': v.port,
                'scanner': v.scanner,
            })

        # Текущий шаг: "nmap|Сканирование портов"
        current_step = scan.current_step or ''
        step_name = current_step
        step_label = ''
        if '|' in current_step:
            parts = current_step.split('|', 1)
            step_name = parts[0]
            step_label = parts[1]

        return JsonResponse({
            'status': scan.status,
            'progress': scan.progress,
            'current_step': step_name,
            'current_step_label': step_label,
            'started_at': scan.started_at.isoformat() if scan.started_at else None,
            'steps': steps,
            'vulns': vulns,
            'vulns_count': len(vulns),
        })

class ScanCancelView(View):
    def post(self, request, scan_id):
        scan = get_object_or_404(Scan, id=scan_id)
        if scan.status in ('running', 'pending'):
            scan.status = 'failed'
            scan.current_step = 'Отменён пользователем'
            scan.completed_at = timezone.now()
            scan.save(update_fields=['status', 'current_step', 'completed_at'])

            # Убить процесс если он висит
            from .task_runner import cancel_scan
            cancel_scan(scan_id)

        next_url = request.POST.get('next', '')
        if next_url:
            return redirect(next_url)
        return redirect('scan_detail', scan_id=scan.id)

class ScanScoreView(View):
    def get(self, request, scan_id):
        scan = get_object_or_404(
            Scan.objects.select_related('target'),
            id=scan_id,
        )
        from scanner_engine.scoring import calculate_score
        score = calculate_score(scan)
        return render(request, 'scan_score.html', {
            'scan': scan,
            'score': score,
        })


class VulnerabilityListView(View):
    def get(self, request):
        qs = Vulnerability.objects.select_related(
            'scan', 'scan__target'
        ).order_by('-severity_score', '-created_at')

        severity = request.GET.get('severity')
        scanner = request.GET.get('scanner')
        search = request.GET.get('q', '').strip()
        fp = request.GET.get('fp')

        if severity:
            qs = qs.filter(severity=severity)
        if scanner:
            qs = qs.filter(scanner=scanner)
        if search:
            qs = qs.filter(Q(title__icontains=search) | Q(target__icontains=search))
        if fp == '1':
            qs = qs.filter(is_false_positive=True)
        else:
            qs = qs.filter(is_false_positive=False)

        scanners = (
            Vulnerability.objects.values_list('scanner', flat=True)
            .distinct().order_by('scanner')
        )

        return render(request, 'vulnerability_list.html', {
            'vulns': qs[:200],
            'total': qs.count(),
            'severity': severity,
            'scanner': scanner,
            'search': search,
            'scanners': scanners,
        })


class VulnerabilityDetailView(View):
    def get(self, request, vuln_id):
        vuln = get_object_or_404(
            Vulnerability.objects.select_related('scan', 'scan__target'),
            id=vuln_id,
        )
        similar = (
            Vulnerability.objects
            .filter(title=vuln.title, is_false_positive=False)
            .exclude(id=vuln.id)
            .select_related('scan__target')[:10]
        )
        return render(request, 'vulnerability_detail.html', {
            'vuln': vuln,
            'similar': similar,
        })


class ToggleFalsePositiveView(View):
    def post(self, request, vuln_id):
        vuln = get_object_or_404(Vulnerability, id=vuln_id)
        vuln.is_false_positive = not vuln.is_false_positive
        vuln.save(update_fields=['is_false_positive'])
        return redirect('vulnerability_detail', vuln_id=vuln.id)


# ─── Цели ─────────────────────────────────────────────────

class TargetListView(View):
    def get(self, request):
        targets = Target.objects.annotate(
            scan_count=Count('scans')
        ).order_by('-created_at')
        return render(request, 'target_list.html', {
            'targets': targets,
        })


class TargetDeleteView(View):
    def post(self, request, target_id):
        target = get_object_or_404(Target, id=target_id)
        target.delete()
        return redirect('target_list')


class TargetImportView(View):
    """Импорт целей из текстового списка."""
    def get(self, request):
        return render(request, 'target_import.html')

    def post(self, request):
        text = request.POST.get('targets_text', '').strip()
        if not text:
            return render(request, 'target_import.html', {
                'error': 'Введите хотя бы одну цель',
            })

        from apps.targets.validators import validate_target
        imported = 0
        errors = []

        for line in text.split('\n'):
            line = line.strip()
            if not line or line.startswith('#'):
                continue

            result = validate_target(line)
            if result['valid']:
                _, created = Target.objects.get_or_create(
                    address=result['normalized'],
                    defaults={
                        'name': result['normalized'],
                        'target_type': result['type'],
                    },
                )
                if created:
                    imported += 1
            else:
                errors.append(f'{line}: {result["error"]}')

        return render(request, 'target_import.html', {
            'success': f'Импортировано: {imported}',
            'errors': errors,
        })


# ─── Настройки ────────────────────────────────────────────

class SettingsView(View):
    def get(self, request):
        from .models import CustomProfile, SCANNER_DEFAULTS
        from tools_installer import is_tool_available, get_tool_path, add_tools_to_path

        add_tools_to_path()

        tools = {}
        for key, info in SCANNER_DEFAULTS.items():
            binary = info.get('binary')
            if binary:
                installed = is_tool_available(binary)
                path = get_tool_path(binary) if installed else '— не найден'
                tools[key] = {
                    'label': info['label'],
                    'description': info['description'],
                    'installed': installed,
                    'path': path,
                }
            else:
                tools[key] = {
                    'label': info['label'],
                    'description': info['description'],
                    'installed': True,
                    'path': 'Встроенный (Python)',
                }

        custom_profiles = CustomProfile.objects.all()

        return render(request, 'settings.html', {
            'tools': tools,
            'custom_profiles': custom_profiles,
        })


class ProfileCreateView(View):
    """Создание кастомного профиля."""
    def get(self, request):
        return render(request, 'profile_create.html', {
            'scanner_defaults': SCANNER_DEFAULTS,
        })

    def post(self, request):
        name = request.POST.get('name', '').strip()
        description = request.POST.get('description', '').strip()

        if not name:
            return render(request, 'profile_create.html', {
                'scanner_defaults': SCANNER_DEFAULTS,
                'error': 'Введите название профиля',
            })

        if CustomProfile.objects.filter(name=name).exists():
            return render(request, 'profile_create.html', {
                'scanner_defaults': SCANNER_DEFAULTS,
                'error': f'Профиль "{name}" уже существует',
            })

        enabled = {}
        args = {}
        for key in SCANNER_DEFAULTS:
            enabled[key] = request.POST.get(f'enabled_{key}') == 'on'
            if SCANNER_DEFAULTS[key]['has_args']:
                custom_args = request.POST.get(f'args_{key}', '').strip()
                args[key] = custom_args if custom_args else SCANNER_DEFAULTS[key]['default_args']

        CustomProfile.objects.create(
            name=name,
            description=description,
            enabled_scanners=enabled,
            scanner_args=args,
        )

        return redirect('settings')


class ProfileEditView(View):
    """Редактирование кастомного профиля."""
    def get(self, request, profile_id):
        profile = get_object_or_404(CustomProfile, id=profile_id)
        # Подготовить данные для шаблона
        scanners_data = {}
        for key, info in SCANNER_DEFAULTS.items():
            scanners_data[key] = {
                **info,
                'enabled': profile.enabled_scanners.get(key, False),
                'args': profile.scanner_args.get(key, info.get('default_args', '')),
            }
        return render(request, 'profile_edit.html', {
            'profile': profile,
            'scanners_data': scanners_data,
        })

    def post(self, request, profile_id):
        profile = get_object_or_404(CustomProfile, id=profile_id)

        name = request.POST.get('name', '').strip()
        description = request.POST.get('description', '').strip()

        if not name:
            return redirect('profile_edit', profile_id=profile.id)

        # Проверить уникальность имени (кроме текущего)
        if CustomProfile.objects.filter(name=name).exclude(id=profile.id).exists():
            scanners_data = {}
            for key, info in SCANNER_DEFAULTS.items():
                scanners_data[key] = {
                    **info,
                    'enabled': profile.enabled_scanners.get(key, False),
                    'args': profile.scanner_args.get(key, info.get('default_args', '')),
                }
            return render(request, 'profile_edit.html', {
                'profile': profile,
                'scanners_data': scanners_data,
                'error': f'Профиль "{name}" уже существует',
            })

        enabled = {}
        args = {}
        for key in SCANNER_DEFAULTS:
            enabled[key] = request.POST.get(f'enabled_{key}') == 'on'
            if SCANNER_DEFAULTS[key]['has_args']:
                custom_args = request.POST.get(f'args_{key}', '').strip()
                args[key] = custom_args if custom_args else SCANNER_DEFAULTS[key]['default_args']

        profile.name = name
        profile.description = description
        profile.enabled_scanners = enabled
        profile.scanner_args = args
        profile.save()

        return redirect('settings')

class ProfileDeleteView(View):
    def post(self, request, profile_id):
        profile = get_object_or_404(CustomProfile, id=profile_id)
        profile.delete()
        return redirect('settings')


# ─── ИИ АНАЛИЗ (LM Studio + MITRE ATT&CK) ──────────────────────────────────

# Настройка подключения к LM Studio (порт 1234)
client = OpenAI(
    base_url="http://127.0.0.1:1234/v1",
    api_key="lm-studio" 
)

# Загружаем базу MITRE ATT&CK 1 раз при старте сервера
try:
    mitre_data = MitreAttackData("enterprise-attack.json")
    print("База MITRE ATT&CK успешно загружена.")
except Exception as e:
    print(f"ВНИМАНИЕ: Не удалось загрузить MITRE ATT&CK. Ошибка: {e}")
    mitre_data = None

def map_to_attack(vuln_title, port=None, description='', evidence=''):
    if not mitre_data:
        return []

    text = ' '.join([
        str(vuln_title or ''),
        str(description or ''),
        str(evidence or '')
    ]).lower()

    matches = []

    rules = [
        {
            'technique_id': 'T1110.001',
            'keywords': [
                'password guessing',
                'password brute force',
                'weak password',
                'default password'
            ],
            'confidence': 'high',
            'reason': 'Обнаружены признаки слабых или подбираемых паролей'
        },
        {
            'technique_id': 'T1190',
            'keywords': [
                'sql injection',
                'command injection',
                'remote code execution',
                'rce',
                'exploitable web vulnerability'
            ],
            'confidence': 'high',
            'reason': 'Обнаружены признаки потенциальной эксплуатации веб-приложения'
        }
    ]

    for rule in rules:
        if any(keyword in text for keyword in rule['keywords']):
            tech = mitre_data.get_object_by_attack_id(
                rule['technique_id'],
                'attack-pattern'
            )

            if tech:
                matches.append({
                    'technique': tech,
                    'technique_id': rule['technique_id'],
                    'confidence': rule['confidence'],
                    'reason': rule['reason']
                })

    return matches

@csrf_exempt
def api_ai_analyze(request, scan_id):
    if request.method != 'POST':
        return JsonResponse(
            {'error': 'Метод не поддерживается'},
            status=405
        )

    scan = get_object_or_404(Scan, id=scan_id)

    vulns = Vulnerability.objects.filter(
        scan=scan,
        is_false_positive=False
    )

    context_text = (
        f"Цель сканирования: {scan.target.address}\n"
        f"Профиль сканирования: {scan.get_profile_display()}\n\n"
        "Обнаруженные проблемы безопасности "
        "и связанные техники MITRE ATT&CK:\n"
    )

    if vulns.exists():
        for v in vulns:
            attack_matches = map_to_attack(
                v.title,
                v.port,
                v.description,
                v.evidence
            )

            context_text += (
                f"\n- Уровень критичности: {v.severity.upper()}\n"
                f"  Название: {v.title}\n"
                f"  Порт: {v.port or 'Не указан'}\n"
                f"  Описание: {v.description or 'Отсутствует'}\n"
                f"  Свидетельства: {v.evidence or 'Отсутствуют'}\n"
            )

            if attack_matches:
                context_text += "  Сопоставленные техники MITRE ATT&CK:\n"

                for match in attack_matches:
                    tech = match['technique']

                    context_text += (
                        f"    - {tech.name} "
                        f"({match['technique_id']})\n"
                        f"      Достоверность сопоставления: "
                        f"{match['confidence']}\n"
                        f"      Основание: {match['reason']}\n"
                    )
            else:
                context_text += (
                    "  Связанные техники MITRE ATT&CK "
                    "не определены.\n"
                )
    else:
        context_text += "- Уязвимостей не обнаружено.\n"

    try:
        response = client.chat.completions.create(
            model="google/gemma-4-e4b",
            messages=[
                {
                    "role": "system",
                    "content": (
                        "Ты — эксперт по кибербезопасности "
                        "(Red Team и Blue Team). "
                        "Твоя задача — анализировать результаты "
                        "сканирования и связанные с ними техники "
                        "MITRE ATT&CK. "
                        "Не ограничивайся перечислением обнаружений. "
                        "Анализируй их взаимосвязь и описывай "
                        "потенциальные векторы атак. "
                        "Не представляй предположительные "
                        "сопоставления как подтверждённые факты. "
                        "Учитывай, что открытый порт сам по себе "
                        "не доказывает возможность эксплуатации."
                    )
                },
                {
                    "role": "user",
                    "content": (
                        f"Данные сканирования:\n{context_text}\n\n"
                        "Составь аналитический отчет "
                        "строго по следующему шаблону:\n\n"
                        "### 1. Потенциальные векторы атак "
                        "(Attack Vectors)\n"
                        "Опиши, как обнаруженные проблемы могут "
                        "быть связаны между собой и какие "
                        "потенциальные пути проникновения "
                        "они могут образовывать. Используй "
                        "идентификаторы и названия техник "
                        "MITRE ATT&CK, если они были определены. "
                        "Не утверждай, что атака возможна, "
                        "если результаты сканирования этого "
                        "не подтверждают.\n\n"
                        "### 2. Меры по устранению (Mitigation)\n"
                        "Предложи конкретные технические меры "
                        "по устранению обнаруженных проблем. "
                        "Не выдумывай версии программного "
                        "обеспечения и параметры конфигурации, "
                        "которые отсутствуют в исходных данных.\n\n"
                        "### 3. Общий вывод\n"
                        "Дай краткую оценку состояния безопасности "
                        "исследуемой инфраструктуры с учетом "
                        "критичности обнаруженных проблем."
                    )
                }
            ],
            temperature=0.4,
            max_tokens=8000
        )

        ai_text = response.choices[0].message.content

        scan.ai_report = ai_text
        scan.save(update_fields=['ai_report'])

        return JsonResponse({'report': ai_text})

    except Exception as e:
        return JsonResponse(
            {'error': f'Ошибка при формировании AI-отчета: {str(e)}'},
            status=500
        )