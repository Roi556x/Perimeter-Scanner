import re
import os
import platform
import subprocess
import ctypes
from .base import BaseScanner


class MasscanScanner(BaseScanner):
    name = 'masscan'
    binary = 'masscan'

    def _get_masscan_dir(self):
        """Папка где лежит masscan.exe."""
        binary_path = self.get_binary_path()
        return os.path.dirname(binary_path)

    def _quick_test(self):
        """Быстрая проверка что masscan запускается (без DLL диалога)."""
        try:
            path = self.get_binary_path()
            creationflags = 0
            old_error_mode = None

            if platform.system() == 'Windows':
                creationflags = subprocess.CREATE_NO_WINDOW

                SEM_FAILCRITICALERRORS = 0x0001
                SEM_NOGPFAULTERRORBOX = 0x0002
                SEM_NOOPENFILEERRORBOX = 0x8000
                old_error_mode = ctypes.windll.kernel32.SetErrorMode(
                    SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
                )

            try:
                result = subprocess.run(
                    [path, '--version'],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    creationflags=creationflags,
                )
                return result.returncode == 0 or 'masscan' in (result.stdout + result.stderr).lower()
            finally:
                if old_error_mode is not None:
                    ctypes.windll.kernel32.SetErrorMode(old_error_mode)

        except Exception:
            return False

    def run(self):
        if not self.is_available():
            raise FileNotFoundError('masscan не найден')

        if not self._quick_test():
            masscan_dir = self._get_masscan_dir()
            dll_path = os.path.join(masscan_dir, 'libwinpthread-1.dll')

            if not os.path.exists(dll_path):
                desc = (
                    f'Отсутствует libwinpthread-1.dll в {masscan_dir}\n'
                    f'Скопируйте её из MSYS2 (...\\msys64\\mingw64\\bin\\) '
                    f'в папку tools\\bin\\masscan.exe'
                )
            else:
                desc = 'masscan не запускается. Возможно exe повреждён.'

            return {
                'raw_output': f'masscan: ошибка запуска\n{desc}',
                'vulnerabilities': [{
                    'severity': 'info',
                    'title': 'Masscan: ошибка запуска',
                    'description': desc,
                    'target': self.target,
                    'port': None,
                    'evidence': 'libwinpthread-1.dll not found',
                    'recommendation': 'Скопируйте libwinpthread-1.dll в папку masscan',
                    'references': ['https://www.msys2.org/'],
                }],
            }

        # masscan запустился — сканируем
        if self.profile == 'deep':
            default = '-p 0-65535 --rate 1000 --wait 3'
        else:
            default = '-p 1-10000 --rate 500 --wait 3'

        args = self.get_args(default)
        cmd = [self.binary, self.target] + args

        result = self.run_command(cmd, timeout=600)
        raw = result['stdout'] + '\n' + result['stderr']
        vulns = self._parse(result['stdout'])

        if not result['stdout'].strip() and result['stderr'].strip():
            vulns.append({
                'severity': 'info',
                'title': 'Masscan: ошибка',
                'description': result['stderr'][:2000],
                'target': self.target,
                'port': None,
                'evidence': result['stderr'][:500],
                'recommendation': 'Проверьте установку masscan и Npcap',
                'references': [],
            })

        return {
            'raw_output': raw,
            'vulnerabilities': vulns,
        }

    def _parse(self, output):
        vulns = []
        ports_found = set()

        for line in output.split('\n'):
            match = re.search(r'Discovered open port (\d+)/(\w+) on ([\d.]+)', line)
            if match:
                port = int(match.group(1))
                protocol = match.group(2)
                host = match.group(3)

                if port not in ports_found:
                    ports_found.add(port)
                    vulns.append({
                        'severity': 'info',
                        'title': f'Открытый порт {port}/{protocol} (masscan)',
                        'description': f'Masscan обнаружил открытый порт {port}/{protocol} на {host}.',
                        'target': host,
                        'port': port,
                        'evidence': line.strip(),
                        'recommendation': 'Проверьте необходимость этого порта',
                        'references': [],
                    })

        if len(ports_found) > 100:
            vulns.append({
                'severity': 'high',
                'title': f'Обнаружено {len(ports_found)} открытых портов',
                'description': 'Большое количество открытых портов.',
                'target': self.target,
                'port': None,
                'evidence': f'Всего: {len(ports_found)}',
                'recommendation': 'Закройте неиспользуемые порты',
                'references': [],
            })

        return vulns
