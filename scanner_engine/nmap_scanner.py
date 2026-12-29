import re
from .base import BaseScanner


class NmapScanner(BaseScanner):
    name = 'nmap'
    binary = 'nmap'

    WEB_SERVICES = {
        'http', 'https', 'http-alt', 'http-proxy', 'https-alt',
        'ssl/http', 'ssl/https', 'http-mgmt',
    }

    WEB_KEYWORDS = [
        'http', 'web', 'wsgi', 'nginx', 'apache', 'iis',
        'tomcat', 'jetty', 'lighttpd', 'caddy', 'flask',
        'django', 'express', 'node',
    ]

    def run(self):
        if not self.is_available():
            raise FileNotFoundError('nmap не найден')

        # Дефолтные аргументы если профиль не задал свои
        fallback = {
            'safe': '-sV -T4 --top-ports 100',
            'standard': '-sV -sC -T3 --top-ports 1000',
            'deep': '-sV -sC -A -T4 -p-',
        }
        default = fallback.get(self.profile, fallback['standard'])
        args = self.get_args(default)

        # ВСЕГДА добавить -Pn — без него localhost и многие хосты "Host seems down"
        args_lower = [a.lower() for a in args]
        if '-pn' not in args_lower:
            args.insert(0, '-Pn')

        cmd = [self.binary] + args + [self.target]

        result = self.run_command(cmd, timeout=600)
        raw = result['stdout'] + '\n' + result['stderr']

        open_ports = self._parse_ports(result['stdout'])
        vulns = self._parse_vulns(result['stdout'], result['stderr'])

        web_ports = []
        ssl_ports = []
        web_urls = []

        for port_info in open_ports:
            port = port_info['port']
            service = port_info.get('service', '').lower()
            product = port_info.get('product', '').lower()
            combined = f'{service} {product}'

            is_ssl = 'ssl' in combined or 'https' in combined or port in (443, 8443)
            is_web = (
                service in self.WEB_SERVICES
                or any(kw in combined for kw in self.WEB_KEYWORDS)
                or port in (80, 443, 8080, 8000, 8443, 8888, 3000, 5000, 9090)
            )

            if is_ssl:
                ssl_ports.append(port)
                if is_web:
                    web_ports.append(port)
                    web_urls.append(f'https://{self.target}:{port}')
            elif is_web:
                web_ports.append(port)
                web_urls.append(f'http://{self.target}:{port}')

        os_info = self._parse_os(result['stdout'])

        # Пометить connect() mode
        stderr = result.get('stderr', '')
        if 'npcap' in stderr.lower() or 'connect() mode' in stderr.lower():
            raw += '\n\n[i] Nmap работает в connect() mode (Npcap не установлен)'

        return {
            'raw_output': raw,
            'vulnerabilities': vulns,
            'open_ports': open_ports,
            'web_ports': web_ports,
            'ssl_ports': ssl_ports,
            'web_urls': web_urls,
            'os_info': os_info,
        }

    def _parse_ports(self, output):
        ports = []
        port_re = re.compile(
            r'^(\d+)/(\w+)\s+open\s+(\S+)\s*(.*?)$',
            re.MULTILINE
        )
        for match in port_re.finditer(output):
            port = int(match.group(1))
            protocol = match.group(2)
            service = match.group(3)
            product = match.group(4).strip()
            ports.append({
                'port': port,
                'protocol': protocol,
                'service': service,
                'product': product,
            })
        return ports

    def _parse_os(self, output):
        os_match = re.search(r'OS details:\s*(.+)', output)
        if os_match:
            return os_match.group(1).strip()
        service_match = re.search(r'Service Info: OS:\s*([^;]+)', output)
        if service_match:
            return service_match.group(1).strip()
        return ''

    def _parse_vulns(self, stdout, stderr):
        vulns = []

        dangerous_ports = {
            21: ('FTP', 'medium', 'Может допускать анонимный доступ'),
            23: ('Telnet', 'high', 'Передаёт данные в открытом виде'),
            25: ('SMTP', 'low', 'Может использоваться для рассылки спама'),
            53: ('DNS', 'low', 'Проверьте на zone transfer'),
            110: ('POP3', 'medium', 'Передаёт пароли в открытом виде'),
            135: ('MSRPC', 'medium', 'Windows RPC — цель для атак'),
            139: ('NetBIOS', 'medium', 'Может раскрывать информацию'),
            445: ('SMB', 'high', 'Частая цель для эксплоитов (EternalBlue)'),
            1433: ('MSSQL', 'high', 'База данных доступна из сети'),
            1521: ('Oracle', 'high', 'База данных доступна из сети'),
            3306: ('MySQL', 'high', 'База данных доступна из сети'),
            3389: ('RDP', 'medium', 'Удалённый рабочий стол доступен'),
            5432: ('PostgreSQL', 'high', 'База данных доступна из сети'),
            5900: ('VNC', 'high', 'Удалённый доступ без шифрования'),
            6379: ('Redis', 'critical', 'Часто без аутентификации'),
            27017: ('MongoDB', 'critical', 'Часто без аутентификации'),
        }

        port_re = re.compile(r'^(\d+)/\w+\s+open\s+', re.MULTILINE)
        for match in port_re.finditer(stdout):
            port = int(match.group(1))
            if port in dangerous_ports:
                name, severity, note = dangerous_ports[port]
                vulns.append({
                    'severity': severity,
                    'title': f'Открыт порт {port} ({name})',
                    'description': f'Порт {port} ({name}) доступен из сети. {note}.',
                    'target': self.target,
                    'port': port,
                    'evidence': match.group(0).strip(),
                    'recommendation': f'Ограничьте доступ к порту {port} через firewall',
                    'references': [],
                })

        # NSE уязвимости
        vuln_patterns = [
            (r'VULNERABLE', 'high'),
            (r'smb-vuln-', 'critical'),
            (r'ssl-heartbleed', 'critical'),
            (r'http-shellshock', 'critical'),
        ]
        for pattern, severity in vuln_patterns:
            if re.search(pattern, stdout):
                block = self._extract_script_block(stdout, pattern)
                vulns.append({
                    'severity': severity,
                    'title': f'Nmap NSE: {pattern}',
                    'description': block[:2000],
                    'target': self.target,
                    'port': None,
                    'evidence': block[:500],
                    'recommendation': 'Срочно исправьте обнаруженную уязвимость',
                    'references': [],
                })

        if 'Message signing enabled but not required' in stdout:
            vulns.append({
                'severity': 'medium',
                'title': 'SMB: подпись сообщений не обязательна',
                'description': 'Возможна MITM атака на SMB.',
                'target': self.target,
                'port': 445,
                'evidence': 'Message signing enabled but not required',
                'recommendation': 'Включите обязательную подпись SMB',
                'references': [],
            })

        return vulns

    def _extract_script_block(self, output, pattern):
        lines = output.split('\n')
        result = []
        capture = False
        for line in lines:
            if pattern.lower() in line.lower():
                capture = True
            if capture:
                result.append(line)
                if line.strip() == '' and len(result) > 2:
                    break
        return '\n'.join(result[:20])