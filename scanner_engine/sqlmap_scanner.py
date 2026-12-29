import sys
import shutil
from .base import BaseScanner


class SqlmapScanner(BaseScanner):
    name = 'sqlmap'
    binary = 'sqlmap'

    def _find_sqlmap(self):
        """Найти исполняемый sqlmap."""
        # 1. sqlmap в PATH (pip install sqlmap ставит скрипт)
        found = shutil.which('sqlmap')
        if found:
            return [found]

        # 2. Попробовать как Python entry point
        # pip install sqlmap создаёт Scripts/sqlmap.exe на Windows
        import os
        scripts_dir = os.path.dirname(sys.executable)
        for name in ['sqlmap', 'sqlmap.exe', 'sqlmap.cmd']:
            candidate = os.path.join(scripts_dir, name)
            if os.path.isfile(candidate):
                return [candidate]

        # 3. Через Python API
        try:
            import sqlmap
            sqlmap_path = sqlmap.__file__
            # sqlmap/__init__.py → sqlmap/ dir → найти __main__.py или main.py
            import os
            sqlmap_dir = os.path.dirname(sqlmap_path)
            main_py = os.path.join(sqlmap_dir, '__main__.py')
            if os.path.isfile(main_py):
                return [sys.executable, main_py]
            # Альтернатива: запустить через sqlmap.main
            cli_py = os.path.join(sqlmap_dir, 'sqlmap.py')
            if os.path.isfile(cli_py):
                return [sys.executable, cli_py]
        except ImportError:
            pass

        return None

    def is_available(self):
        return self._find_sqlmap() is not None

    def run(self):
        sqlmap_cmd = self._find_sqlmap()
        if not sqlmap_cmd:
            raise FileNotFoundError('sqlmap не найден (pip install sqlmap)')

        ctx = getattr(self, 'pipeline_context', {})
        urls_to_check = self._collect_urls(ctx)

        if not urls_to_check:
            return {
                'raw_output': 'Нет URL для проверки SQL-инъекций.\n'
                              'SQLmap работает с веб-приложениями — нужны URL с параметрами.',
                'vulnerabilities': [],
            }

        default = '--batch --level=1 --risk=1 --timeout=15 --retries=1 --forms --smart'
        args = self.get_args(default)

        all_raw = []
        all_vulns = []

        if ctx.get('web_urls') or ctx.get('discovered_urls'):
            all_raw.append(f'[pipeline] Проверяемые URL: {len(urls_to_check)}')
            all_raw.append('')

        for url in urls_to_check:
            all_raw.append(f'─── SQLmap: {url} ───')

            cmd = sqlmap_cmd + ['-u', url] + args
            result = self.run_command(cmd, timeout=300)

            stdout = result['stdout']
            stderr = result['stderr']
            raw = f'{stdout}\n{stderr}'.strip()

            all_raw.append(raw[:5000])
            all_raw.append('')

            vulns = self._parse(stdout, url)
            all_vulns.extend(vulns)

        return {
            'raw_output': '\n'.join(all_raw),
            'vulnerabilities': all_vulns,
        }

    def _collect_urls(self, ctx):
        """Собрать URL для проверки из контекста пайплайна."""
        urls = []
        seen = set()

        for url in ctx.get('discovered_urls', []):
            normalized = url.rstrip('/')
            if normalized not in seen:
                seen.add(normalized)
                urls.append(url)

        for url in ctx.get('web_urls', []):
            normalized = url.rstrip('/')
            if normalized not in seen:
                seen.add(normalized)
                urls.append(url)

        if not urls:
            target = self.target
            if not target.startswith(('http://', 'https://')):
                target = f'http://{target}'
            urls.append(target)

        max_urls = 5
        if self.profile == 'deep':
            max_urls = 15
        elif self.profile == 'quick':
            max_urls = 3

        return urls[:max_urls]

    def _parse(self, output, url=''):
        vulns = []
        target = url or self.target

        if not output:
            return vulns

        output_lower = output.lower()

        if 'is vulnerable' in output_lower or 'sql injection' in output_lower:
            injection_types = []
            for line in output.split('\n'):
                if 'Type:' in line:
                    injection_types.append(line.strip())
                elif 'Parameter:' in line:
                    injection_types.append(line.strip())

            details = '\n'.join(injection_types[:10]) if injection_types else ''

            vulns.append({
                'severity': 'critical',
                'title': f'SQL Injection обнаружена: {target}',
                'description': f'sqlmap обнаружил SQL инъекцию на {target}.\n\n{details}',
                'target': target,
                'port': None,
                'evidence': output[:2000],
                'recommendation': 'Используйте параметризованные запросы (prepared statements). '
                                  'Настройте WAF. Проверьте все входные данные.',
                'references': [
                    'https://owasp.org/www-community/attacks/SQL_Injection',
                    'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
                ],
            })

        if 'waf' in output_lower or 'firewall' in output_lower:
            vulns.append({
                'severity': 'info',
                'title': f'WAF обнаружен: {target}',
                'description': 'sqlmap обнаружил Web Application Firewall.',
                'target': target,
                'port': None,
                'evidence': 'WAF/IPS detected',
                'recommendation': 'WAF защищает от автоматических атак — хороший знак',
                'references': [],
            })

        return vulns