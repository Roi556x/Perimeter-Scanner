import re
import os
import tempfile
import socket
from .base import BaseScanner


class HydraScanner(BaseScanner):
    name = 'hydra'
    binary = 'hydra'

    DEFAULT_SERVICES = {
        21: 'ftp',
        22: 'ssh',
        23: 'telnet',
        3306: 'mysql',
        5432: 'postgres',
        3389: 'rdp',
    }

    DEFAULT_LOGINS = ['admin', 'root', 'user', 'test', 'guest']
    DEFAULT_PASSWORDS = ['admin', 'root', 'password', '123456', 'test', '1234', 'guest', '']

    def _is_port_open(self, port, timeout=2):
        """Быстрая проверка что порт открыт ПЕРЕД запуском hydra."""
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((self.target, port))
            sock.close()
            return result == 0
        except Exception:
            return False

    def run(self):
        if not self.is_available():
            raise FileNotFoundError('hydra не найден')

        vulns = []
        raw_parts = []

        services = self._get_services()

        for port, service in services.items():
            # FIX: проверить порт ПЕРЕД запуском hydra
            if not self._is_port_open(port):
                raw_parts.append(f'--- {service}:{port} --- ПОРТ ЗАКРЫТ, пропуск')
                continue

            result = self._check_service(port, service)
            raw_parts.append(result['raw'])
            vulns.extend(result['vulns'])

        return {
            'raw_output': '\n'.join(raw_parts),
            'vulnerabilities': vulns,
        }

    def _get_services(self):
        if self.profile == 'deep':
            return self.DEFAULT_SERVICES
        return {22: 'ssh', 21: 'ftp'}

    def _check_service(self, port, service):
        vulns = []

        login_file = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)
        pass_file = tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False)

        try:
            login_file.write('\n'.join(self.DEFAULT_LOGINS))
            login_file.close()
            pass_file.write('\n'.join(self.DEFAULT_PASSWORDS))
            pass_file.close()

            default = '-t 4 -f -I'
            args = self.get_args(default)

            cmd = [
                self.binary,
                '-L', login_file.name,
                '-P', pass_file.name,
                '-s', str(port),
            ] + args + [
                self.target,
                service,
            ]

            # FIX: таймаут 20 секунд — порт уже проверен, долго ждать нечего
            result = self.run_command(cmd, timeout=20)
            raw = f"--- {service}:{port} ---\n{result['stdout']}\n{result['stderr']}"

            for line in result['stdout'].split('\n'):
                match = re.search(
                    r'$$(\d+)$$$$(\w+)$$.*login:\s*(\S+)\s+password:\s*(.*)',
                    line
                )
                if match:
                    found_port = int(match.group(1))
                    found_service = match.group(2)
                    found_login = match.group(3)
                    found_password = match.group(4).strip()

                    vulns.append({
                        'severity': 'critical',
                        'title': f'Слабый пароль: {found_service} ({found_login})',
                        'description': (
                            f'Hydra обнаружил слабый пароль для {found_service} '
                            f'на порту {found_port}. Логин: {found_login}'
                        ),
                        'target': self.target,
                        'port': found_port,
                        'evidence': f'login: {found_login}, password: '
                                    f'{"*" * len(found_password) if found_password else "(пустой)"}',
                        'recommendation': 'Немедленно смените пароль. Настройте fail2ban.',
                        'references': ['https://owasp.org/www-community/attacks/Brute_force_attack'],
                    })

            return {'raw': raw, 'vulns': vulns}

        finally:
            try:
                os.unlink(login_file.name)
            except Exception:
                pass
            try:
                os.unlink(pass_file.name)
            except Exception:
                pass
