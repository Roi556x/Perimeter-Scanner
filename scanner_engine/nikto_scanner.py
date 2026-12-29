import os
import re
import shutil
import platform
import subprocess
import tempfile
from pathlib import Path
from .base import BaseScanner, TOOLS_DIR


class NiktoScanner(BaseScanner):
    name = 'nikto'
    binary = 'nikto'

    def _find_perl(self):
        """Найти perl: tools/perl/ → системный PATH."""
        candidates = [
            TOOLS_DIR / 'perl' / 'perl' / 'bin' / 'perl.exe',
            TOOLS_DIR / 'perl' / 'bin' / 'perl.exe',
            TOOLS_DIR / 'perl' / 'perl.exe',
        ]
        for p in candidates:
            if p.exists():
                return str(p)

        system_perl = shutil.which('perl')
        if system_perl:
            return system_perl

        return None

    def _find_nikto_pl(self):
        """Найти nikto.pl в tools/nikto/."""
        nikto_dir = TOOLS_DIR / 'nikto'
        if not nikto_dir.exists():
            return None
        for root, dirs, files in os.walk(nikto_dir):
            for f in files:
                if f == 'nikto.pl':
                    return str(Path(root) / f)
        return None

    def _ensure_perl_modules(self, perl):
        """Проверить и установить недостающие Perl-модули."""
        required_modules = ['XML::Writer', 'JSON::PP', 'Net::SSLeay']
        env = self._get_perl_env(perl)

        for module in required_modules:
            try:
                result = subprocess.run(
                    [perl, '-e', f'use {module}; print "ok"'],
                    capture_output=True, text=True, timeout=10,
                    env=env, encoding='utf-8', errors='replace',
                )
                if result.returncode == 0 and 'ok' in result.stdout:
                    continue

                subprocess.run(
                    [perl, '-MCPAN', '-e',
                     f'CPAN::Shell->notest("install", "{module}")'],
                    capture_output=True, text=True, timeout=300,
                    env=env, encoding='utf-8', errors='replace',
                )
            except Exception:
                pass

    def _get_perl_env(self, perl):
        """Подготовить окружение для Perl с правильными путями к DLL."""
        env = os.environ.copy()
        perl_path = Path(perl)
        perl_bin = str(perl_path.parent)
        perl_root = perl_path.parent.parent
        strawberry_root = perl_root.parent

        extra_paths = []

        c_bin = strawberry_root / 'c' / 'bin'
        if c_bin.exists():
            extra_paths.append(str(c_bin))

        extra_paths.append(perl_bin)

        for sub in ['site/bin', 'vendor/bin']:
            p = perl_root / sub
            if p.exists():
                extra_paths.append(str(p))

        c_lib = strawberry_root / 'c' / 'lib'
        if c_lib.exists():
            extra_paths.append(str(c_lib))

        env['PATH'] = ';'.join(extra_paths) + ';' + env.get('PATH', '')

        if platform.system() == 'Windows':
            env['PYTHONIOENCODING'] = 'utf-8'

        return env

    def is_available(self):
        """Nikto требует Perl + nikto.pl."""
        perl = self._find_perl()
        nikto = self._find_nikto_pl()
        return perl is not None and nikto is not None

    def run(self):
        perl = self._find_perl()
        if not perl:
            raise FileNotFoundError(
                'Perl не найден. Запустите программу для автоустановки.')

        nikto_pl = self._find_nikto_pl()
        if not nikto_pl:
            raise FileNotFoundError('nikto.pl не найден')

        self._ensure_perl_modules(perl)

        ctx = getattr(self, 'pipeline_context', {})
        env = self._get_perl_env(perl)

        # Nikto datadir
        nikto_dir = Path(nikto_pl).parent
        for sub in ['.', '..']:
            check = (nikto_dir / sub).resolve()
            if (check / 'nikto.conf').exists() or \
               (check / 'databases').exists():
                env['NIKTO_DIR'] = str(check)
                break

        # Из пайплайна — сканировать все web_urls
        web_urls = ctx.get('web_urls', [])
        if not web_urls:
            target_url = self.target
            if not target_url.startswith(('http://', 'https://')):
                target_url = f'http://{target_url}'
            web_urls = [target_url]

        default = '-nointeractive -maxtime 120s'
        args = self.get_args(default)

        all_raw = []
        all_vulns = []
        all_unclassified = []

        if ctx.get('web_urls'):
            all_raw.append(
                f'[pipeline] URL от nmap: {", ".join(ctx["web_urls"])}')
            all_raw.append('')

        # Временная директория — чтобы CSV-файлы Nikto
        # не засоряли корень проекта
        tmp_dir = tempfile.mkdtemp(prefix='nikto_')

        try:
            for url in web_urls:
                all_raw.append(f'─── Сканирование: {url} ───')

                from urllib.parse import urlparse
                parsed = urlparse(url)
                host = parsed.hostname or url
                port = parsed.port or (
                    443 if parsed.scheme == 'https' else 80)

                nikto_args = [
                    perl, nikto_pl,
                    '-h', host,
                    '-p', str(port),
                ]
                if parsed.scheme == 'https':
                    nikto_args.extend(['-ssl'])
                nikto_args.extend(args)

                cmd = nikto_args

                result = self.run_command(
                    cmd, timeout=180, env=env, cwd=tmp_dir)

                stdout = result['stdout']
                stderr = result['stderr']
                raw = f'{stdout}\n{stderr}'.strip()
                all_raw.append(raw)
                all_raw.append('')

                if 'Required module not found' in raw:
                    all_raw.append('[!] Nikto: отсутствуют Perl-модули')
                    continue

                vulns = self._parse(stdout, url)
                all_vulns.extend(vulns)
                all_unclassified.extend(getattr(self, 'unclassified_findings', []))
        finally:
            # Удаляем временную директорию с CSV-мусором
            shutil.rmtree(tmp_dir, ignore_errors=True)

        return {
            'raw_output': '\n'.join(all_raw),
            'vulnerabilities': all_vulns,
            'unclassified_findings': all_unclassified,
        }

    def _parse(self, output, url=None):
        """Разобрать stdout Nikto без повышения неизвестных сообщений до Medium.

        Возвращает только подтверждённые по простым сигнатурам находки.
        Неоднозначные строки сохраняются в self.unclassified_findings для
        ручной проверки и не должны участвовать в расчёте риска автоматически.
        """
        vulns = []
        self.unclassified_findings = []
        if not output:
            return vulns

        target = url or self.target

        # Служебные сообщения Nikto, а не уязвимости.
        diagnostic_phrases = (
            'no cgi directories found',
            'cgi tests skipped',
            'target ip:', 'target hostname:', 'target port:',
            'start time:', 'end time:', 'host(s) tested',
            'ssl info:', 'cite ', '-----------', '0 error(s)',
            'items checked:', 'items found', '[fail]',
            'unable to connect', 'scan terminated',
            'error(s) and', 'platform:', 'server:',
            'your nikto installation', 'no web server found',
        )

        # Используем более специфичные фразы. Короткие токены вроде "rce"
        # проверяются отдельно как слова, чтобы не совпадать с частью слова.
        critical_patterns = (
            r'\bremote code execution\b', r'\brce\b',
            r'\bbackdoor\b', r'\brootkit\b',
            r'\bcommand injection\b', r'\barbitrary file (?:read|write|upload)\b',
        )
        high_patterns = (
            r'\bsql injection\b', r'\bsqli\b',
            r'\bxss\b', r'\bcross[- ]site scripting\b',
            r'\b(?:local|remote) file inclusion\b',
            r'\blfi\b', r'\brfi\b',
            r'\bdirectory traversal\b', r'\bpath traversal\b',
            r'\bshell found\b', r'\bphpinfo(?:\.php)?\b',
        )
        medium_patterns = (
            r'\boutdated\b', r'\bvulnerable version\b',
            r'\bdefault credentials?\b', r'\bdefault password\b',
            r'\bdirectory listing\b', r'\bdirectory indexing\b',
            r'\bautocomplete\b', r'\bclickjacking\b',
            r'\bx-frame-options\b',
        )
        low_patterns = (
            r'\bserver banner\b', r'\ballowed http methods?\b',
            r'\boptions method\b', r'\bmissing security header\b',
            r'\bx-content-type-options\b', r'\bx-xss-protection\b',
        )

        for raw_line in output.splitlines():
            line = raw_line.strip()
            if not line.startswith('+'):
                continue

            finding = line.lstrip('+').strip()
            if len(finding) < 10:
                continue

            lower = finding.casefold()
            if any(phrase in lower for phrase in diagnostic_phrases):
                continue

            # Классификация сверху вниз: более высокая критичность имеет приоритет.
            if any(re.search(pattern, lower) for pattern in critical_patterns):
                severity = 'critical'
                classification = 'signature'
            elif any(re.search(pattern, lower) for pattern in high_patterns):
                severity = 'high'
                classification = 'signature'
            elif any(re.search(pattern, lower) for pattern in medium_patterns):
                severity = 'medium'
                classification = 'signature'
            elif any(re.search(pattern, lower) for pattern in low_patterns):
                severity = 'low'
                classification = 'signature'
            else:
                # Неизвестная строка не становится уязвимостью Medium/ Critical.
                self.unclassified_findings.append({
                    'target': target,
                    'message': finding,
                    'evidence': line,
                    'requires_review': True,
                    'risk_eligible': False,
                })
                continue

            references = []
            osvdb_ids = re.findall(r'OSVDB-\d+', finding, flags=re.IGNORECASE)
            references = [f'https://osvdb.org/{item.upper()}' for item in osvdb_ids]

            vulns.append({
                'severity': severity,
                'title': finding[:200],
                'description': finding,
                'target': target,
                'port': None,
                'evidence': line,
                'recommendation': self._get_recommendation(severity, finding),
                'references': references,
                'classification': classification,
                'requires_review': True,
                'risk_eligible': True,
            })

        return vulns

    def _get_recommendation(self, severity, finding):
        """Подбор рекомендации на основе находки."""
        lower = finding.lower()

        if 'x-frame' in lower or 'clickjacking' in lower:
            return 'Добавьте заголовок X-Frame-Options: DENY или SAMEORIGIN'
        if 'x-content-type' in lower:
            return 'Добавьте заголовок X-Content-Type-Options: nosniff'
        if 'x-xss-protection' in lower:
            return 'Добавьте заголовок X-XSS-Protection: 1; mode=block'
        if 'directory listing' in lower or 'indexing' in lower:
            return 'Отключите листинг директорий на веб-сервере'
        if 'outdated' in lower or 'version' in lower:
            return 'Обновите программное обеспечение до актуальной версии'
        if 'default' in lower and \
           ('password' in lower or 'credential' in lower):
            return 'Смените учётные данные по умолчанию'
        if 'phpinfo' in lower:
            return 'Удалите файл phpinfo.php с продакшн-сервера'
        if severity == 'critical':
            return 'Критическая уязвимость — немедленно устраните'
        if severity == 'high':
            return 'Высокий риск — устраните в ближайшее время'

        return 'Изучите находку и устраните если применимо'