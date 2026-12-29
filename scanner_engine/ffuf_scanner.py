import json
import os
import tempfile
from pathlib import Path
from .base import BaseScanner, TOOLS_DIR


class FfufScanner(BaseScanner):
    name = 'ffuf'
    binary = 'ffuf'

    BUILTIN_WORDLIST = [
        'admin', 'login', 'wp-admin', 'wp-login.php', 'administrator',
        'phpmyadmin', 'dashboard', 'api', 'console', 'config',
        '.env', '.git', '.htaccess', 'robots.txt', 'sitemap.xml',
        'backup', 'test', 'dev', 'staging', 'old',
        'uploads', 'images', 'assets', 'static', 'media',
        'cgi-bin', 'server-status', 'server-info', '.well-known',
        'wp-content', 'wp-includes', 'xmlrpc.php', 'readme.html',
        'license.txt', 'web.config', 'crossdomain.xml',
        'favicon.ico', 'humans.txt', 'security.txt',
        '.git/config', '.svn/entries', '.DS_Store',
        'vendor', 'node_modules', 'package.json', 'composer.json',
        'graphql', 'v1', 'v2', 'health', 'status', 'info', 'metrics',
    ]

    def _get_wordlist(self):
        """Найти или создать словарь."""
        search_paths = [
            TOOLS_DIR / 'wordlists' / 'common.txt',
            TOOLS_DIR / 'ffuf' / 'wordlist.txt',
            TOOLS_DIR / 'wordlists' / 'directory-list-2.3-small.txt',
        ]
        for p in search_paths:
            if p.exists():
                return str(p)

        linux_paths = [
            '/usr/share/wordlists/common.txt',
            '/usr/share/wordlists/dirb/common.txt',
            '/usr/share/seclists/Discovery/Web-Content/common.txt',
        ]
        for p in linux_paths:
            if os.path.exists(p):
                return p

        builtin_path = TOOLS_DIR / 'wordlists' / 'builtin-common.txt'
        builtin_path.parent.mkdir(parents=True, exist_ok=True)
        builtin_path.write_text('\n'.join(self.BUILTIN_WORDLIST), encoding='utf-8')
        return str(builtin_path)

    def run(self):
        if not self.is_available():
            raise FileNotFoundError('ffuf не найден')

        ctx = getattr(self, 'pipeline_context', {})

        # Из пайплайна — URL найденные nmap/httpx
        web_urls = ctx.get('web_urls', [])

        if not web_urls:
            url = self.target
            if not url.startswith(('http://', 'https://')):
                url = f'http://{url}'
            web_urls = [url]

        wordlist = self._get_wordlist()
        default = '-mc 200,201,301,302,403 -t 10 -timeout 5'
        args = self.get_args(default)

        all_raw = []
        all_vulns = []
        discovered_urls = []

        if ctx.get('web_urls'):
            all_raw.append(f'[pipeline] URL от nmap: {", ".join(ctx["web_urls"])}')
            all_raw.append('')

        for url in web_urls:
            raw, vulns, found_urls = self._scan_url(url, wordlist, args)
            all_raw.extend(raw)
            all_vulns.extend(vulns)
            discovered_urls.extend(found_urls)

        return {
            'raw_output': '\n'.join(all_raw),
            'vulnerabilities': all_vulns,
            'discovered_urls': discovered_urls,
        }

    def _scan_url(self, url, wordlist, args):
        """Сканировать один URL."""
        raw_parts = [f'─── Перебор: {url} ───']
        vulns = []
        found_urls = []

        output_file = tempfile.NamedTemporaryFile(
            mode='w', suffix='.json', delete=False
        )
        output_file.close()

        try:
            cmd = [
                self.binary,
                '-u', f'{url}/FUZZ',
                '-w', wordlist,
                '-o', output_file.name,
                '-of', 'json',
                '-s',
                '-noninteractive',
            ] + args

            result = self.run_command(cmd, timeout=120)

            output_data = ''
            try:
                with open(output_file.name, 'r', encoding='utf-8') as f:
                    output_data = f.read()
            except Exception:
                pass

            if output_data:
                vulns, found_urls = self._parse(output_data, url)
                raw_parts.append(output_data[:3000])
            else:
                stderr = result['stderr'].strip()
                if stderr:
                    raw_parts.append(f'  {stderr[:500]}')
                else:
                    raw_parts.append('  Ничего не найдено')

            raw_parts.append('')

        finally:
            try:
                os.unlink(output_file.name)
            except Exception:
                pass

        return raw_parts, vulns, found_urls

    def _parse(self, output, base_url=''):
        vulns = []
        found_urls = []

        if not output or not output.strip():
            return vulns, found_urls

        try:
            data = json.loads(output)
            results = data.get('results', [])

            for r in results[:50]:
                path = r.get('input', {}).get('FUZZ', '')
                status = r.get('status', 0)
                length = r.get('length', 0)
                result_url = r.get('url', f'{base_url}/{path}')

                if path:
                    found_urls.append(result_url)

                    severity = 'info'
                    sensitive = [
                        'admin', 'backup', 'config', '.env', 'wp-admin',
                        'phpmyadmin', '.git', '.htaccess', 'web.config',
                        '.svn', '.DS_Store', 'console', 'dashboard',
                        'server-status', 'server-info',
                    ]

                    if status == 200 and any(s in path.lower() for s in sensitive):
                        severity = 'high'
                    elif status == 403 and any(s in path.lower() for s in sensitive):
                        severity = 'medium'
                    elif status == 403:
                        severity = 'low'

                    vulns.append({
                        'severity': severity,
                        'title': f'Обнаружен путь: /{path} ({status})',
                        'description': f'{result_url} — HTTP {status}, размер {length} байт',
                        'target': base_url,
                        'port': None,
                        'evidence': f'/{path} → {status} ({length} bytes)',
                        'recommendation': 'Ограничьте доступ к служебным путям',
                        'references': [],
                    })
        except json.JSONDecodeError:
            pass

        return vulns, found_urls