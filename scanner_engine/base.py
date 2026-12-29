"""
Базовый класс для всех сканеров.
"""

import subprocess
import shutil
import shlex
import os
import sys
import platform
import ctypes
from abc import ABC, abstractmethod
from pathlib import Path


# Папка tools
if getattr(sys, 'frozen', False):
    _BASE = Path(sys.executable).resolve().parent
else:
    _BASE = Path(__file__).resolve().parent.parent

TOOLS_DIR = _BASE / 'tools'


class BaseScanner(ABC):
    name = 'base'
    binary = None

    def __init__(self, target, profile='standard'):
        self.target = target
        self.profile = profile
        self.custom_args = None
        self.pipeline_context = {}  # Контекст пайплайна — заполняется executor

    def _find_binary(self):
        """Найти бинарник: tools/ → системный PATH."""
        if not self.binary:
            return None

        # 1. tools/ и подпапки (.exe, .bat, .cmd)
        if TOOLS_DIR.exists():
            extensions = ['.exe', '.bat', '.cmd', '']
            search_dirs = [TOOLS_DIR]

            for sub in TOOLS_DIR.iterdir():
                if sub.is_dir():
                    search_dirs.append(sub)
                    for subsub in sub.iterdir():
                        if subsub.is_dir():
                            search_dirs.append(subsub)

            for d in search_dirs:
                for ext in extensions:
                    candidate = d / f'{self.binary}{ext}'
                    if candidate.exists() and candidate.is_file():
                        return str(candidate)

        # 2. Системный PATH
        system_path = shutil.which(self.binary)
        if system_path:
            return system_path

        return None

    def is_available(self):
        """Проверить что инструмент доступен."""
        if self.binary is None:
            return True
        return self._find_binary() is not None

    def get_binary_path(self):
        """Получить полный путь к бинарнику."""
        path = self._find_binary()
        if path:
            return path
        return self.binary

    def get_args(self, default_args=''):
        """
        Вернуть аргументы: кастомные если заданы, иначе дефолтные.
        Поддерживает строку и список.
        """
        if self.custom_args:
            if isinstance(self.custom_args, str):
                return shlex.split(self.custom_args)
            if isinstance(self.custom_args, list):
                return self.custom_args
            if isinstance(self.custom_args, dict):
                # Словарь — собрать в список
                result = []
                for k, v in self.custom_args.items():
                    result.append(str(k))
                    if v is not None and v != '':
                        result.append(str(v))
                return result
        if isinstance(default_args, str):
            return shlex.split(default_args)
        if isinstance(default_args, list):
            return default_args
        return []

    def get_web_urls(self):
        """Получить веб-URL из контекста пайплайна."""
        return self.pipeline_context.get('web_urls', [])

    def get_ssl_ports(self):
        """Получить SSL порты из контекста пайплайна."""
        return self.pipeline_context.get('ssl_ports', [])

    def get_web_ports(self):
        """Получить веб-порты из контекста пайплайна."""
        return self.pipeline_context.get('web_ports', [])

    def get_open_ports(self):
        """Получить все открытые порты из контекста пайплайна."""
        return self.pipeline_context.get('open_ports', [])

    def get_discovered_urls(self):
        """Получить URL найденные при переборе."""
        return self.pipeline_context.get('discovered_urls', [])

    def run_command(self, cmd, timeout=300, env=None, cwd=None):
        """Выполнить команду. Первый элемент заменяется на полный путь."""
        # Заменить имя бинарника на полный путь
        if cmd and self.binary and cmd[0] == self.binary:
            cmd[0] = self.get_binary_path()

        try:
            creationflags = 0
            old_error_mode = None

            if platform.system() == 'Windows':
                creationflags = subprocess.CREATE_NO_WINDOW

                # Подавить диалог "DLL не найдена"
                SEM_FAILCRITICALERRORS = 0x0001
                SEM_NOGPFAULTERRORBOX = 0x0002
                SEM_NOOPENFILEERRORBOX = 0x8000
                old_error_mode = ctypes.windll.kernel32.SetErrorMode(
                    SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX
                )

            try:
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                    shell=isinstance(cmd, str),
                    creationflags=creationflags,
                    env=env,
                    cwd=cwd,
                    encoding='utf-8',
                    errors='replace',
                )
                return {
                    'stdout': result.stdout or '',
                    'stderr': result.stderr or '',
                    'return_code': result.returncode,
                    'timed_out': False,
                }
            finally:
                if old_error_mode is not None:
                    ctypes.windll.kernel32.SetErrorMode(old_error_mode)

        except subprocess.TimeoutExpired:
            return {
                'stdout': '',
                'stderr': f'Таймаут: {timeout} секунд',
                'return_code': -1,
                'timed_out': True,
            }
        except FileNotFoundError:
            raise FileNotFoundError(f'{self.binary} не найден')
        except OSError as e:
            return {
                'stdout': '',
                'stderr': f'Ошибка запуска: {e}',
                'return_code': -1,
                'timed_out': False,
            }
    @abstractmethod
    def run(self):
        pass