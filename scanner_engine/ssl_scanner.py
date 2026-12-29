import ssl
import socket
from datetime import datetime
from .base import BaseScanner


class SslScanner(BaseScanner):
    name = 'ssl'
    binary = None

    def run(self):
        vulns = []
        raw_parts = []
        hostname = self.target
        ctx_data = getattr(self, 'pipeline_context', {})

        # Из пайплайна — SSL порты найденные nmap
        ssl_ports = ctx_data.get('ssl_ports', [])

        # Если пайплайн пустой — стандартный 443
        if not ssl_ports:
            ssl_ports = [443]

        # Дополнительно проверить порты которые могут быть SSL
        extra_ssl = [443, 8443, 993, 995, 465]
        open_ports = [p['port'] for p in ctx_data.get('open_ports', [])]
        for p in extra_ssl:
            if p in open_ports and p not in ssl_ports:
                ssl_ports.append(p)

        if ctx_data.get('ssl_ports') or ctx_data.get('open_ports'):
            raw_parts.append(f'[pipeline] SSL-порты для проверки: {ssl_ports}')
            raw_parts.append('')

        ssl_found = False

        for port in ssl_ports:
            port_raw, port_vulns = self._check_ssl_port(hostname, port)
            raw_parts.extend(port_raw)
            vulns.extend(port_vulns)
            if port_vulns or any('Protocol:' in r for r in port_raw):
                ssl_found = True
            raw_parts.append('')

        # Если ни один SSL порт не ответил
        if not ssl_found and not vulns:
            # Проверить есть ли веб-порты без SSL
            web_ports = ctx_data.get('web_ports', [])
            non_ssl_web = [p for p in web_ports if p not in ssl_ports]
            if non_ssl_web:
                vulns.append({
                    'severity': 'medium',
                    'title': 'Веб-серверы без SSL/TLS',
                    'description': f'Обнаружены веб-серверы на портах {non_ssl_web} без SSL шифрования.',
                    'target': hostname,
                    'port': non_ssl_web[0],
                    'evidence': f'HTTP порты без SSL: {non_ssl_web}',
                    'recommendation': 'Настройте HTTPS для всех веб-сервисов',
                    'references': [],
                })

        return {
            'raw_output': '\n'.join(raw_parts),
            'vulnerabilities': vulns,
        }

    def _check_ssl_port(self, hostname, port):
        """Проверить SSL на конкретном порту."""
        raw_parts = []
        vulns = []

        raw_parts.append(f'─── SSL проверка: {hostname}:{port} ───')

        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    protocol = ssock.version()

                    raw_parts.append(f'  Protocol: {protocol}')
                    raw_parts.append(f'  Cipher: {cipher}')

                    # Subject
                    subject = dict(x[0] for x in cert.get('subject', []))
                    cn = subject.get('commonName', 'N/A')
                    raw_parts.append(f'  Common Name: {cn}')

                    # Issuer
                    issuer = dict(x[0] for x in cert.get('issuer', []))
                    issuer_cn = issuer.get('commonName', 'N/A')
                    issuer_org = issuer.get('organizationName', 'N/A')
                    raw_parts.append(f'  Issuer: {issuer_cn} ({issuer_org})')

                    # SAN
                    san = cert.get('subjectAltName', [])
                    san_list = [v for _, v in san]
                    if san_list:
                        raw_parts.append(f'  SAN: {", ".join(san_list[:10])}')

                    # Даты
                    not_before = cert.get('notBefore', '')
                    not_after = cert.get('notAfter', '')
                    raw_parts.append(f'  Valid From: {not_before}')
                    raw_parts.append(f'  Valid Until: {not_after}')

                    # Проверить срок
                    if not_after:
                        exp_date = datetime.strptime(not_after, '%b %d %H:%M:%S %Y %Z')
                        days_left = (exp_date - datetime.utcnow()).days
                        raw_parts.append(f'  Days Left: {days_left}')

                        if days_left < 0:
                            vulns.append({
                                'severity': 'critical',
                                'title': f'SSL сертификат истёк (порт {port})',
                                'description': f'Сертификат для {cn} истёк {not_after}.',
                                'target': hostname,
                                'port': port,
                                'evidence': f'Expired: {not_after}, CN={cn}',
                                'recommendation': 'Немедленно обновите SSL сертификат',
                                'references': [],
                            })
                        elif days_left < 30:
                            vulns.append({
                                'severity': 'high',
                                'title': f'SSL сертификат истекает через {days_left} дней (порт {port})',
                                'description': f'Сертификат для {cn} истекает {not_after}.',
                                'target': hostname,
                                'port': port,
                                'evidence': f'Expires: {not_after}, Days left: {days_left}',
                                'recommendation': 'Обновите SSL сертификат',
                                'references': [],
                            })
                        elif days_left < 90:
                            vulns.append({
                                'severity': 'low',
                                'title': f'SSL сертификат истекает через {days_left} дней (порт {port})',
                                'description': f'Сертификат для {cn} истекает {not_after}.',
                                'target': hostname,
                                'port': port,
                                'evidence': f'Expires: {not_after}, Days left: {days_left}',
                                'recommendation': 'Запланируйте обновление SSL сертификата',
                                'references': [],
                            })

                    # Устаревшие протоколы
                    if protocol in ('TLSv1', 'TLSv1.1', 'SSLv3', 'SSLv2'):
                        vulns.append({
                            'severity': 'high',
                            'title': f'Устаревший протокол: {protocol} (порт {port})',
                            'description': f'Сервер использует {protocol}, который считается небезопасным.',
                            'target': hostname,
                            'port': port,
                            'evidence': f'Protocol: {protocol}',
                            'recommendation': 'Настройте TLSv1.2 или TLSv1.3',
                            'references': [],
                        })

                    # Слабые шифры
                    if cipher:
                        cipher_name = cipher[0] if cipher else ''
                        weak_ciphers = ['RC4', 'DES', 'MD5', 'NULL', 'EXPORT', 'anon']
                        if any(w.lower() in cipher_name.lower() for w in weak_ciphers):
                            vulns.append({
                                'severity': 'high',
                                'title': f'Слабый шифр: {cipher_name} (порт {port})',
                                'description': f'Используется небезопасный шифр {cipher_name}.',
                                'target': hostname,
                                'port': port,
                                'evidence': f'Cipher: {cipher_name}',
                                'recommendation': 'Отключите слабые шифры в конфигурации',
                                'references': [],
                            })

                    # Проверить соответствие CN hostname
                    if cn != 'N/A' and hostname not in cn and not any(
                        hostname == s for s in san_list
                    ):
                        # Проверить wildcard
                        cn_match = False
                        for name in [cn] + san_list:
                            if name.startswith('*.'):
                                domain = name[2:]
                                if hostname.endswith(domain):
                                    cn_match = True
                                    break
                            elif hostname == name:
                                cn_match = True
                                break

                        if not cn_match:
                            vulns.append({
                                'severity': 'medium',
                                'title': f'SSL: имя хоста не совпадает (порт {port})',
                                'description': f'Сертификат для {cn}, но подключение к {hostname}.',
                                'target': hostname,
                                'port': port,
                                'evidence': f'CN={cn}, Host={hostname}, SAN={san_list[:5]}',
                                'recommendation': 'Получите сертификат для правильного домена',
                                'references': [],
                            })

        except ssl.SSLCertVerificationError as e:
            raw_parts.append(f'  SSL Verification Error: {e}')
            vulns.append({
                'severity': 'high',
                'title': f'SSL сертификат не прошёл проверку (порт {port})',
                'description': str(e),
                'target': hostname,
                'port': port,
                'evidence': str(e)[:500],
                'recommendation': 'Установите валидный SSL сертификат',
                'references': [],
            })
        except socket.timeout:
            raw_parts.append(f'  Таймаут соединения')
        except ConnectionRefusedError:
            raw_parts.append(f'  Порт {port} закрыт')
        except OSError as e:
            err_str = str(e)
            if 'No connection' in err_str or 'forcibly closed' in err_str:
                raw_parts.append(f'  Порт {port} не поддерживает SSL')
            else:
                raw_parts.append(f'  Ошибка: {err_str[:200]}')

        return raw_parts, vulns