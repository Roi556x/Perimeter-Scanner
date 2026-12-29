#!/usr/bin/env python
"""
Perimeter Scanner — Единая точка входа.
Автоматически настраивает окружение, устанавливает инструменты, запускает сервер.
"""

import os
import sys
import socket
import threading
import webbrowser
import time
from pathlib import Path

# Определяем базовую папку
if getattr(sys, 'frozen', False):
    BASE_DIR = Path(sys.executable).resolve().parent
else:
    BASE_DIR = Path(__file__).resolve().parent

os.chdir(BASE_DIR)
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'config.settings')

# Создать необходимые папки
for folder in ['data', 'logs', 'tools', 'static', 'templates']:
    (BASE_DIR / folder).mkdir(exist_ok=True)


def print_banner():
    print()
    print("  ╔═══════════════════════════════════════╗")
    print("  ║      Perimeter Security Scanner       ║")
    print("  ╚═══════════════════════════════════════╝")
    print()


def install_tools():
    """Проверить и установить инструменты."""
    from tools_installer import check_and_install_all, add_tools_to_path
    check_and_install_all(auto_install=True)
    add_tools_to_path()


def run_migrations():
    """Подготовить базу данных."""
    print("[*] Подготовка базы данных...")
    import django
    django.setup()

    from django.core.management import call_command
    try:
        call_command('makemigrations', 'scanning', verbosity=0)
    except Exception:
        pass
    call_command('migrate', '--run-syncdb', verbosity=0)
    print("[+] База данных готова")


def find_free_port(start=8000):
    """Найти свободный порт."""
    for port in range(start, start + 100):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(('127.0.0.1', port))
                return port
        except OSError:
            continue
    return start


def open_browser(port):
    """Открыть браузер с задержкой."""
    time.sleep(2)
    url = f'http://127.0.0.1:{port}'
    print(f"[+] Открываю браузер: {url}")
    webbrowser.open(url)


def run_server(port):
    """Запустить Django сервер."""
    from django.core.management import call_command

    print()
    print(f"  ══════════════════════════════════════")
    print(f"  Сервер: http://127.0.0.1:{port}")
    print(f"  Ctrl+C для остановки")
    print(f"  ══════════════════════════════════════")
    print()

    call_command('runserver', f'127.0.0.1:{port}', '--noreload')


def main():
    print_banner()

    # 1. Установка инструментов
    try:
        install_tools()
    except Exception as e:
        print(f"[!] Ошибка установки инструментов: {e}")
        print("[*] Продолжаю без некоторых инструментов...")

    # 2. Миграции
    run_migrations()

    # 3. Найти порт
    port = find_free_port()

    # 4. Открыть браузер
    browser_thread = threading.Thread(target=open_browser, args=(port,), daemon=True)
    browser_thread.start()

    # 5. Запустить сервер
    try:
        run_server(port)
    except KeyboardInterrupt:
        print("\n[*] Остановка сервера...")
        from apps.scanning.task_runner import shutdown
        shutdown()
        print("[+] Готово")


if __name__ == '__main__':
    main()
