import requests
import urllib3
from .base import BaseScanner

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class HeadersScanner(BaseScanner):
    name = 'headers'
    binary = None

    def run(self):
        vulns = []
        raw_parts = []
        target = self.target
        ctx = getattr(self, 'pipeline_context', {})

        # Собрать URL для проверки
        if target.startswith(('http://', 'https://')):
            urls_to_try = [target]
        else:
            urls_to_try = []

            # Из пайплайна — nmap уже нашёл веб-порты
            web_urls = ctx.get('web_urls', [])
            if web_urls:
                urls_to_try = list(web_urls)
                raw_parts.append(f'[pipeline] Получены URL от nmap: {", ".join(web_urls)}')
            else:
                # Fallback — стандартные порты
                web_ports = ctx.get('web_ports', [])
                ssl_ports = ctx.get('ssl_ports', [])

                if web_ports or ssl_ports:
                    for port in ssl_ports:
                        urls_to_try.append(f'https://{target}:{port}')
                    for port in web_ports:
                        if port not in ssl_ports:
                            urls_to_try.append(f'http://{target}:{port}')
                else:
                    urls_to_try = [
                        f'https://{target}',
                        f'http://{target}',
                        f'http://{target}:8080',
                        f'http://{target}:8000',
                    ]

        # Проверить каждый URL
        all_headers = []

        for try_url in urls_to_try:
            try:
                resp = requests.get(
                    try_url, timeout=10, verify=False,
                    allow_redirects=True,
                    headers={'User-Agent': 'PerimeterScanner/1.0'}
                )
                all_headers.append({
                    'url': try_url,
                    'status': resp.status_code,
                    'headers': resp.headers,
                })
                raw_parts.append(f'✓ {try_url} — Status: {resp.status_code}')
                raw_parts.append('  ' + '\n  '.join(
                    f'{k}: {v}' for k, v in resp.headers.items()
                ))
                raw_parts.append('')
            except requests.exceptions.SSLError:
                raw_parts.append(f'✗ {try_url} — SSL ошибка')
                http_url = try_url.replace('https://', 'http://', 1)
                if http_url != try_url:
                    try:
                        resp = requests.get(
                            http_url, timeout=10, verify=False,
                            allow_redirects=True,
                        )
                        all_headers.append({
                            'url': http_url,
                            'status': resp.status_code,
                            'headers': resp.headers,
                        })
                        raw_parts.append(f'✓ {http_url} — Status: {resp.status_code}')
                    except Exception:
                        raw_parts.append(f'✗ {http_url} — недоступен')
            except requests.exceptions.ConnectionError:
                raw_parts.append(f'✗ {try_url} — недоступен')
            except Exception as e:
                raw_parts.append(f'✗ {try_url} — {str(e)[:100]}')

        raw = '\n'.join(raw_parts)

        if not all_headers:
            return {
                'raw_output': raw or 'Веб-серверы не обнаружены',
                'vulnerabilities': [],
            }

        # Проверить заголовки для каждого URL
        checks = {
            'X-Frame-Options': {
                'severity': 'medium',
                'title': 'Отсутствует X-Frame-Options',
                'description': 'Риск Clickjacking — сайт может быть встроен в iframe.',
                'recommendation': 'Добавьте X-Frame-Options: DENY или SAMEORIGIN',
            },
            'X-Content-Type-Options': {
                'severity': 'low',
                'title': 'Отсутствует X-Content-Type-Options',
                'description': 'Браузер может неверно интерпретировать MIME-тип.',
                'recommendation': 'Добавьте X-Content-Type-Options: nosniff',
            },
            'Strict-Transport-Security': {
                'severity': 'medium',
                'title': 'Отсутствует HSTS',
                'description': 'Нет принудительного HTTPS.',
                'recommendation': 'Добавьте Strict-Transport-Security: max-age=31536000',
            },
            'Content-Security-Policy': {
                'severity': 'medium',
                'title': 'Отсутствует Content-Security-Policy',
                'description': 'Нет политики загрузки контента — риск XSS.',
                'recommendation': 'Настройте CSP',
            },
            'X-XSS-Protection': {
                'severity': 'low',
                'title': 'Отсутствует X-XSS-Protection',
                'description': 'Полезен для старых браузеров.',
                'recommendation': 'Добавьте X-XSS-Protection: 1; mode=block',
            },
            'Permissions-Policy': {
                'severity': 'low',
                'title': 'Отсутствует Permissions-Policy',
                'description': 'Нет ограничений на использование API браузера.',
                'recommendation': 'Добавьте Permissions-Policy',
            },
        }

        # Проверяем только первый успешный URL (чтобы не дублировать)
        checked_urls = set()

        for entry in all_headers:
            url = entry['url']
            headers = entry['headers']
            header_keys_lower = {k.lower() for k in headers.keys()}

            # Пропустить если один и тот же хост:порт
            from urllib.parse import urlparse
            parsed = urlparse(url)
            host_port = f'{parsed.hostname}:{parsed.port}'
            if host_port in checked_urls:
                continue
            checked_urls.add(host_port)

            for header, check in checks.items():
                if header.lower() not in header_keys_lower:
                    vulns.append({
                        'severity': check['severity'],
                        'title': f'{check["title"]} ({url})',
                        'description': check['description'],
                        'target': url,
                        'port': parsed.port,
                        'evidence': f'Заголовок {header} отсутствует',
                        'recommendation': check['recommendation'],
                        'references': [],
                    })

            # Раскрытие версии сервера
            import re
            server = headers.get('Server', '')
            if server and re.search(r'[\d.]+', server):
                vulns.append({
                    'severity': 'low',
                    'title': f'Раскрытие версии сервера: {server}',
                    'description': 'Заголовок Server раскрывает версию ПО.',
                    'target': url,
                    'port': parsed.port,
                    'evidence': f'Server: {server}',
                    'recommendation': 'Скройте версию в настройках',
                    'references': [],
                })

            # X-Powered-By
            powered = headers.get('X-Powered-By', '')
            if powered:
                vulns.append({
                    'severity': 'low',
                    'title': f'Раскрытие технологии: {powered}',
                    'description': 'Заголовок X-Powered-By раскрывает серверную технологию.',
                    'target': url,
                    'port': parsed.port,
                    'evidence': f'X-Powered-By: {powered}',
                    'recommendation': 'Удалите заголовок X-Powered-By',
                    'references': [],
                })

        return {
            'raw_output': raw,
            'vulnerabilities': vulns,
        }