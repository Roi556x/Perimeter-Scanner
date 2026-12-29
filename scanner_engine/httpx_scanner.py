import json
from .base import BaseScanner


class HttpxScanner(BaseScanner):
    name = 'httpx'
    binary = 'httpx'

    def run(self):
        if not self.is_available():
            raise FileNotFoundError('httpx не найден')

        ctx = getattr(self, 'pipeline_context', {})

        # Из пайплайна — URL найденные nmap
        targets = ctx.get('web_urls', [])

        if not targets:
            # Fallback
            if self.target.startswith(('http://', 'https://')):
                targets = [self.target]
            else:
                targets = [
                    f'http://{self.target}',
                    f'https://{self.target}',
                    f'http://{self.target}:8080',
                    f'http://{self.target}:8000',
                ]

        default = '-status-code -title -tech-detect -follow-redirects'
        args = self.get_args(default)

        all_stdout = ''
        web_urls = []
        technologies = []
        raw_parts = []

        if ctx.get('web_urls'):
            raw_parts.append(f'[pipeline] URL от nmap: {", ".join(ctx["web_urls"])}')
            raw_parts.append('')

        for url in targets:
            cmd = [self.binary, '-u', url, '-json', '-silent'] + args
            result = self.run_command(cmd, timeout=30)
            stdout = result['stdout'].strip()
            if stdout:
                all_stdout += stdout + '\n'
                raw_parts.append(f'✓ {url}')
                # Добавить в web_urls
                if url not in web_urls:
                    web_urls.append(url)
            else:
                raw_parts.append(f'✗ {url} — нет ответа')

        vulns = self._parse(all_stdout, technologies)

        if not all_stdout.strip():
            raw_parts.append('')
            raw_parts.append('Веб-серверов не обнаружено')

        return {
            'raw_output': '\n'.join(raw_parts),
            'vulnerabilities': vulns,
            'web_urls': web_urls,
            'technologies': technologies,
        }

    def _parse(self, output, technologies):
        vulns = []
        seen = set()

        for line in output.strip().split('\n'):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                url = data.get('url', '')
                if url in seen:
                    continue
                seen.add(url)

                status = data.get('status_code', 0)
                title = data.get('title', '')
                techs = data.get('tech', [])

                for tech in techs:
                    if tech not in technologies:
                        technologies.append(tech)
                    vulns.append({
                        'severity': 'info',
                        'title': f'Технология: {tech}',
                        'description': f'httpx обнаружил {tech} на {url}.',
                        'target': url,
                        'port': None,
                        'evidence': f'Technology: {tech}',
                        'recommendation': 'Убедитесь что версия актуальна',
                        'references': [],
                    })

                if status:
                    vulns.append({
                        'severity': 'info',
                        'title': f'Веб-сервер: {url} → {status} {title}'.strip(),
                        'description': f'URL: {url}\nСтатус: {status}\nЗаголовок: {title}',
                        'target': url,
                        'port': None,
                        'evidence': f'{url} → {status} "{title}"',
                        'recommendation': '',
                        'references': [],
                    })

            except json.JSONDecodeError:
                continue
        return vulns