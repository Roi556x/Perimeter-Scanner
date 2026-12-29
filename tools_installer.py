"""
Автоматическая загрузка и установка инструментов сканирования.
Все инструменты скачиваются в папку tools/ — не загрязняют систему.
"""

import os
import sys
import ssl
import shutil
import zipfile
import urllib.request
import subprocess
import ctypes
from pathlib import Path


# Определяем папку tools
if getattr(sys, 'frozen', False):
    BASE_DIR = Path(sys.executable).resolve().parent
else:
    BASE_DIR = Path(__file__).resolve().parent

TOOLS_DIR = BASE_DIR / 'tools'
TOOLS_DIR.mkdir(exist_ok=True)

_ssl_context = ssl.create_default_context()
_ssl_context.check_hostname = False
_ssl_context.verify_mode = ssl.CERT_NONE


# ─── Конфигурация инструментов ──────────────────────────────────────

TOOLS = {
    'nmap': {
        'check': 'nmap',
        'url': 'https://nmap.org/dist/nmap-7.92-win32.zip',
        'zip_folder': 'nmap-7.92',
        'exe_name': 'nmap.exe',
        'type': 'zip',
    },
    'masscan': {
        'check': 'masscan',
        'type': 'masscan_special',
    },
    'httpx': {
        'check': 'httpx',
        'url': 'https://github.com/projectdiscovery/httpx/releases/download/v1.8.1/httpx_1.8.1_windows_amd64.zip',
        'zip_folder': '',
        'exe_name': 'httpx.exe',
        'type': 'zip',
    },
    'ffuf': {
        'check': 'ffuf',
        'url': 'https://github.com/ffuf/ffuf/releases/download/v2.1.0/ffuf_2.1.0_windows_amd64.zip',
        'zip_folder': '',
        'exe_name': 'ffuf.exe',
        'type': 'zip',
    },
    'sqlmap': {
        'check': 'sqlmap',
        'pip_package': 'sqlmap',
        'type': 'pip',
    },
    'nikto': {
        'check': 'nikto',
        'url': 'https://github.com/sullo/nikto/archive/refs/heads/master.zip',
        'zip_folder': 'nikto-master',
        'type': 'nikto_special',
        'check_file': 'nikto.pl',
    },
    'hydra': {
        'check': 'hydra',
        'url': 'https://github.com/maaaaz/thc-hydra-windows/archive/refs/heads/master.zip',
        'zip_folder': 'thc-hydra-windows-master',
        'exe_name': 'hydra.exe',
        'type': 'zip',
    },
}

# ═══════════════════════════════════════════════════════════════════
#  Проверка и установка Perl (для Nikto)
# ═══════════════════════════════════════════════════════════════════

PERL_ZIP_URL = 'https://github.com/StrawberryPerl/Perl-Dist-Strawberry/releases/download/SP_54022_64bit/strawberry-perl-5.40.2.2-64bit-portable.zip'
PERL_DIR = TOOLS_DIR / 'perl'


def find_perl():
    """Найти perl: tools/perl/ → системный PATH."""
    # 1. tools/perl/perl/bin/perl.exe (Strawberry portable)
    candidates = [
        PERL_DIR / 'perl' / 'bin' / 'perl.exe',
        PERL_DIR / 'bin' / 'perl.exe',
        PERL_DIR / 'perl.exe',
    ]
    for p in candidates:
        if p.exists():
            return str(p)

    # 2. Системный PATH
    system_perl = shutil.which('perl')
    if system_perl:
        return system_perl

    return None


def is_perl_installed():
    """Проверить доступен ли Perl."""
    return find_perl() is not None

def install_perl_portable():
    """Скачать и распаковать Strawberry Perl portable в tools/perl/."""
    print("       Strawberry Perl portable (~350 MB) — нужен для Nikto")
    print()

    archive_path = TOOLS_DIR / 'strawberry-perl.zip'

    if not smart_download(PERL_ZIP_URL, archive_path, 'perl'):
        return False

    # Распаковать
    print("       Распаковка Perl (это может занять пару минут)...")
    if PERL_DIR.exists():
        shutil.rmtree(PERL_DIR, ignore_errors=True)
    PERL_DIR.mkdir(exist_ok=True)

    if not extract_zip(archive_path, PERL_DIR):
        return False

    archive_path.unlink(missing_ok=True)

    # Проверить
    perl = find_perl()
    if perl:
        print(f"       Perl установлен: {perl}")

        # Добавить в PATH
        perl_bin = str(Path(perl).parent)
        current_path = os.environ.get('PATH', '')
        if perl_bin not in current_path:
            os.environ['PATH'] = perl_bin + os.pathsep + current_path

        # Установить необходимые Perl-модули для Nikto
        _install_perl_modules(perl)

                # Патч LW2.pm если Nikto уже установлен
        if sys.platform == 'win32':
            nikto_pl_path = get_tool_path('nikto')
            if nikto_pl_path and nikto_pl_path.endswith('.pl'):
                _patch_lw2_nonblock(nikto_pl_path)
                _create_nikto_conf(nikto_pl_path)

        return True

    print("       [!] perl.exe не найден после распаковки")
    return False


def _install_perl_modules(perl):
    """Установить необходимые Perl-модули для Nikto."""
    modules = [
        'XML::Writer',
        'JSON::PP',
        'Net::SSLeay',
        'IO::Socket::SSL',
    ]

    print()
    print("       Установка Perl-модулей для Nikto...")

    perl_path = Path(perl)
    perl_bin = perl_path.parent
    perl_root = perl_path.parent.parent

    # Настроить окружение для cpan
    env = os.environ.copy()
    extra_paths = [str(perl_bin)]
    for sub in ['bin', 'site/bin', 'vendor/bin']:
        p = perl_root / sub
        if p.exists():
            extra_paths.append(str(p))
    # Добавить C-компилятор Strawberry Perl
    c_bin = perl_root.parent / 'c' / 'bin'
    if c_bin.exists():
        extra_paths.append(str(c_bin))
    env['PATH'] = ';'.join(extra_paths) + ';' + env.get('PATH', '')

    for module in modules:
        # Проверить есть ли уже
        try:
            check = subprocess.run(
                [perl, '-e', f'use {module}; print "ok"'],
                capture_output=True, text=True, timeout=10,
                env=env, encoding='utf-8', errors='replace',
            )
            if check.returncode == 0 and 'ok' in check.stdout:
                print(f"       ✓ {module} — уже установлен")
                continue
        except Exception:
            pass

        # Установить
        print(f"       ↓ Устанавливаю {module}...")
        try:
            # Используем cpan с автоконфигурацией
            result = subprocess.run(
                [perl, '-MCPAN', '-e',
                 f'CPAN::Shell->notest("install", "{module}")'],
                capture_output=True, text=True, timeout=300,
                env=env, encoding='utf-8', errors='replace',
            )
            # Проверить результат
            check2 = subprocess.run(
                [perl, '-e', f'use {module}; print "ok"'],
                capture_output=True, text=True, timeout=10,
                env=env, encoding='utf-8', errors='replace',
            )
            if check2.returncode == 0 and 'ok' in check2.stdout:
                print(f"       ✓ {module} — установлен")
            else:
                print(f"       ✗ {module} — не удалось (не критично)")
        except subprocess.TimeoutExpired:
            print(f"       ✗ {module} — таймаут установки")
        except Exception as e:
            print(f"       ✗ {module} — ошибка: {str(e)[:80]}")

    print()

# ═══════════════════════════════════════════════════════════════════
#  Проверка компонентов (Npcap, DLL)
# ═══════════════════════════════════════════════════════════════════

def is_npcap_installed():
    """Проверить установлен ли Npcap/WinPcap."""
    if sys.platform != 'win32':
        return True

    # Проверить DLL в системе
    npcap_dll = os.path.join(
        os.environ.get('SystemRoot', r'C:\Windows'),
        'System32', 'Npcap', 'wpcap.dll'
    )
    if os.path.exists(npcap_dll):
        return True

    # Проверить через реестр
    try:
        import winreg
        for key_path in [r'SOFTWARE\Npcap', r'SOFTWARE\WOW6432Node\Npcap']:
            try:
                key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path)
                winreg.CloseKey(key)
                return True
            except FileNotFoundError:
                continue
    except ImportError:
        pass

    # Попробовать загрузить DLL
    try:
        ctypes.WinDLL('wpcap.dll')
        return True
    except OSError:
        pass

    return False


def get_npcap_installer_path():
    """Найти установщик Npcap в папке nmap."""
    nmap_dir = TOOLS_DIR / 'nmap'
    if nmap_dir.exists():
        for f in nmap_dir.iterdir():
            if f.name.lower().startswith('npcap') and f.suffix == '.exe':
                return str(f)
    return None


def print_npcap_warning():
    """Предупреждение о Npcap."""
    installer = get_npcap_installer_path()
    rel_path = os.path.relpath(installer, BASE_DIR) if installer else None

    print()
    print("  ╔══════════════════════════════════════════════════════════╗")
    print("  ║   ! Компонент Npcap не установлен !                      ║")
    print("  ║                                                          ║")
    print("  ║  Npcap нужен для полноценной работы Nmap:                ║")
    print("  ║  • SYN-сканирование (быстрее и точнее)                   ║")
    print("  ║  • Определение ОС (-O)                                   ║")
    print("  ║  • Traceroute и ping                                     ║")
    print("  ║                                                          ║")
    print("  ║  Без Npcap Nmap работает в режиме connect() —            ║")
    print("  ║  базовое сканирование портов доступно.                   ║")
    print("  ║                                                          ║")

    if rel_path:
        # Выравниваем строку внутри рамки
        line = f"  {rel_path}"
        print(f"  ║  Установите вручную:                                     ║")
        print(f"  ║{line:<58}║")
    else:
        print("  ║  Скачайте: https://npcap.com/#download                  ║")

    print("  ║                                                          ║")
    print("  ║  При установке отметьте:                                 ║")
    print("  ║  ☑ Install in WinPcap API-compatible mode                ║")
    print("  ╚══════════════════════════════════════════════════════════╝")
    print()


def find_masscan_exe():
    """Найти masscan.exe в tools/."""
    for candidate in _find_exe_in_tools('masscan'):
        if candidate.exists():
            return candidate
    return None


def is_masscan_dll_present():
    """Проверить есть ли libwinpthread-1.dll рядом с masscan.exe."""
    masscan_exe = find_masscan_exe()
    if not masscan_exe:
        return True  # masscan не установлен — не показываем предупреждение

    masscan_dir = masscan_exe.parent
    dll_path = masscan_dir / 'libwinpthread-1.dll'
    return dll_path.exists()


def print_masscan_dll_warning():
    """Предупреждение об отсутствии libwinpthread-1.dll."""
    masscan_exe = find_masscan_exe()
    if not masscan_exe:
        return

    masscan_dir = masscan_exe.parent
    rel_dir = os.path.relpath(str(masscan_dir), BASE_DIR)

    print()
    print("  ╔══════════════════════════════════════════════════════════╗")
    print("  ║   ! Masscan: отсутствует libwinpthread-1.dll !           ║")
    print("  ║                                                          ║")
    print("  ║  Эта DLL входит в MinGW и создаётся при сборке           ║")
    print("  ║  masscan через make в MSYS2.                             ║")
    print("  ║                                                          ║")
    print("  ║  Решение:                                                ║")
    print("  ║  1. Установите MSYS2: https://www.msys2.org              ║")
    print("  ║  2. В MSYS2 выполните:                                   ║")
    print("  ║     pacman -S mingw-w64-x86_64-gcc                       ║")
    print("  ║  3. Скопируйте libwinpthread-1.dll из:                   ║")
    print("  ║     C:\\msys64\\mingw64\\bin\\                               ║")
    print("  ║     в папку:                                             ║")

    line = f"  {rel_dir}\\"
    print(f"  ║{line:<58} ║")

    print("  ║                                                          ║")
    print("  ║  Без этой DLL masscan не запустится, но Nmap              ║")
    print("  ║  покрывает тот же функционал.                            ║")
    print("  ╚══════════════════════════════════════════════════════════╝")
    print()


# ═══════════════════════════════════════════════════════════════════
#  Утилиты
# ═══════════════════════════════════════════════════════════════════

def print_status(tool, status, detail=''):
    icons = {
        'ok': '  [+]',
        'download': '  [↓]',
        'skip': '  [-]',
        'fail': '  [!]',
        'install': '  [*]',
        'warn': '  [⚠]',
    }
    icon = icons.get(status, '  [?]')
    msg = f"{icon} {tool}"
    if detail:
        msg += f" — {detail}"
    print(msg)


def is_tool_available(name):
    if shutil.which(name):
        return True
    for candidate in _find_exe_in_tools(name):
        if candidate.exists():
            return True
    if name == 'nikto':
        return _is_nikto_available()
    if name == 'sqlmap':
        return _is_sqlmap_available()
    return False


def _find_exe_in_tools(name):
    if not TOOLS_DIR.exists():
        return
    exe_names = [f'{name}.exe', f'{name}.bat', f'{name}.cmd']
    for exe_name in exe_names:
        yield TOOLS_DIR / exe_name
        sub = TOOLS_DIR / name
        if sub.is_dir():
            yield sub / exe_name
            for child in sub.iterdir():
                if child.is_dir():
                    yield child / exe_name
        for sub in TOOLS_DIR.iterdir():
            if sub.is_dir():
                yield sub / exe_name


def _is_nikto_available():
    nikto_dir = TOOLS_DIR / 'nikto'
    if not nikto_dir.exists():
        return False
    for root, dirs, files in os.walk(nikto_dir):
        for f in files:
            if f == 'nikto.pl':
                return True
    return False


def _is_sqlmap_available():
    try:
        result = subprocess.run(
            [sys.executable, '-c', 'import sqlmap'],
            capture_output=True, timeout=10,
        )
        return result.returncode == 0
    except Exception:
        return False


def get_tool_path(name):
    system = shutil.which(name)
    if system:
        return system
    for candidate in _find_exe_in_tools(name):
        if candidate.exists():
            return str(candidate)
    if name == 'nikto':
        nikto_dir = TOOLS_DIR / 'nikto'
        for root, dirs, files in os.walk(nikto_dir):
            for f in files:
                if f == 'nikto.pl':
                    return str(Path(root) / f)
    if name == 'sqlmap':
        sqlmap_path = shutil.which('sqlmap')
        if sqlmap_path:
            return sqlmap_path
        venv_path = Path(sys.executable).parent / 'sqlmap.exe'
        if venv_path.exists():
            return str(venv_path)
        return 'pip package (Python)'
    return '— не найден'


# ═══════════════════════════════════════════════════════════════════
#  Загрузка файлов
# ═══════════════════════════════════════════════════════════════════

def download_file(url, dest_path, tool_name=''):
    print(f"       Скачиваю: {url[:80]}...")
    try:
        req = urllib.request.Request(url, headers={
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        with urllib.request.urlopen(req, timeout=120, context=_ssl_context) as response:
            total = response.headers.get('Content-Length')
            total = int(total) if total else None
            downloaded = 0
            block_size = 65536
            with open(dest_path, 'wb') as f:
                while True:
                    chunk = response.read(block_size)
                    if not chunk:
                        break
                    f.write(chunk)
                    downloaded += len(chunk)
                    if total:
                        pct = int(downloaded / total * 100)
                        mb = downloaded / (1024 * 1024)
                        total_mb = total / (1024 * 1024)
                        print(f"\r       [{pct:3d}%] {mb:.1f} / {total_mb:.1f} MB",
                              end='', flush=True)
                    else:
                        mb = downloaded / (1024 * 1024)
                        print(f"\r       {mb:.1f} MB скачано...",
                              end='', flush=True)
            print()
            return True
    except urllib.error.HTTPError as e:
        print(f"\n       HTTP ошибка {e.code}: {e.reason}")
        if os.path.exists(dest_path):
            os.unlink(dest_path)
        return False
    except Exception as e:
        print(f"\n       Ошибка загрузки: {e}")
        if os.path.exists(dest_path):
            os.unlink(dest_path)
        return False


def download_file_certifi(url, dest_path, tool_name=''):
    try:
        import requests
        print(f"       Скачиваю (requests): {url[:80]}...")
        r = requests.get(url, stream=True, timeout=120, verify=False)
        r.raise_for_status()
        total = int(r.headers.get('Content-Length', 0))
        downloaded = 0
        with open(dest_path, 'wb') as f:
            for chunk in r.iter_content(chunk_size=65536):
                f.write(chunk)
                downloaded += len(chunk)
                if total:
                    pct = int(downloaded / total * 100)
                    mb = downloaded / (1024 * 1024)
                    print(f"\r       [{pct:3d}%] {mb:.1f} MB",
                          end='', flush=True)
        print()
        return True
    except ImportError:
        return False
    except Exception as e:
        print(f"\n       Ошибка: {e}")
        if os.path.exists(dest_path):
            os.unlink(dest_path)
        return False


def smart_download(url, dest_path, tool_name=''):
    if download_file(url, dest_path, tool_name):
        return True
    print("       Пробую альтернативный метод...")
    return download_file_certifi(url, dest_path, tool_name)


def extract_zip(zip_path, dest_dir):
    try:
        with zipfile.ZipFile(zip_path, 'r') as z:
            z.extractall(dest_dir)
        return True
    except Exception as e:
        print(f"       Ошибка распаковки: {e}")
        return False


# ═══════════════════════════════════════════════════════════════════
#  Установщики инструментов
# ═══════════════════════════════════════════════════════════════════

def install_masscan(name, config):
    if shutil.which('winget'):
        print("       Пробую winget install masscan...")
        try:
            result = subprocess.run(
                ['winget', 'install', '--id', 'masscan.masscan',
                 '--accept-package-agreements', '--accept-source-agreements', '-h'],
                capture_output=True, text=True, timeout=120,
            )
            if result.returncode == 0 and shutil.which('masscan'):
                return True
        except Exception as e:
            print(f"       winget не сработал: {e}")

    if shutil.which('choco'):
        print("       Пробую choco install masscan...")
        try:
            result = subprocess.run(
                ['choco', 'install', 'masscan', '-y', '--no-progress'],
                capture_output=True, text=True, timeout=120,
            )
            if result.returncode == 0:
                return True
        except Exception as e:
            print(f"       choco не сработал: {e}")

    print()
    print("       ╔══════════════════════════════════════════════════╗")
    print("       ║  Masscan нет в виде готового .exe для Windows   ║")
    print("       ║                                                  ║")
    print("       ║  Варианты:                                       ║")
    print("       ║  1. choco install masscan  (нужен Chocolatey)    ║")
    print("       ║  2. WSL: sudo apt install masscan                ║")
    print("       ║  3. Собрать из исходников (нужен VS Build Tools) ║")
    print("       ║                                                  ║")
    print("       ║  Nmap покрывает тот же функционал.               ║")
    print("       ╚══════════════════════════════════════════════════╝")
    print()
    return False


def install_zip_tool(name, config):
    url = config['url']
    exe_name = config.get('exe_name', f'{name}.exe')
    archive_path = TOOLS_DIR / f'{name}.zip'

    if not smart_download(url, archive_path, name):
        return False

    extract_dir = TOOLS_DIR / f'{name}_temp'
    if extract_dir.exists():
        shutil.rmtree(extract_dir, ignore_errors=True)
    extract_dir.mkdir(exist_ok=True)

    if not extract_zip(archive_path, extract_dir):
        return False

    target_dir = TOOLS_DIR / name
    if target_dir.exists():
        shutil.rmtree(target_dir, ignore_errors=True)
    target_dir.mkdir(exist_ok=True)

    exe_found = False
    exe_source_dir = None
    for root, dirs, files in os.walk(extract_dir):
        for f in files:
            if f.lower() == exe_name.lower():
                exe_found = True
                exe_source_dir = Path(root)
                break
        if exe_found:
            break

    if exe_found and exe_source_dir:
        for item in exe_source_dir.iterdir():
            dest = target_dir / item.name
            if item.is_dir():
                shutil.copytree(str(item), str(dest), dirs_exist_ok=True)
            else:
                shutil.copy2(str(item), str(dest))
        print(f"       {exe_name} найден и скопирован")
    else:
        print(f"       {exe_name} не найден, копирую все файлы...")
        for root, dirs, files in os.walk(extract_dir):
            for f in files:
                src = Path(root) / f
                dest = target_dir / f
                try:
                    shutil.copy2(str(src), str(dest))
                except Exception:
                    pass

    shutil.rmtree(extract_dir, ignore_errors=True)
    archive_path.unlink(missing_ok=True)

    final_exe = target_dir / exe_name
    return final_exe.exists()


def install_exe_tool(name, config):
    url = config['url']
    exe_name = config.get('exe_name', f'{name}.exe')
    fallbacks = config.get('fallback_urls', [])

    target_dir = TOOLS_DIR / name
    target_dir.mkdir(exist_ok=True)
    exe_path = target_dir / exe_name

    if smart_download(url, exe_path, name):
        if exe_path.exists() and exe_path.stat().st_size > 10000:
            return True
        else:
            exe_path.unlink(missing_ok=True)

    for fb_url in fallbacks:
        print(f"       Пробую: {fb_url[:80]}...")
        if smart_download(fb_url, exe_path, name):
            if exe_path.exists() and exe_path.stat().st_size > 10000:
                return True
            exe_path.unlink(missing_ok=True)

    return False


def install_pip_tool(name, config):
    package = config.get('pip_package', name)
    print(f"       pip install {package}...")
    try:
        result = subprocess.run(
            [sys.executable, '-m', 'pip', 'install', package, '-q'],
            capture_output=True, text=True, timeout=120,
        )
        if result.returncode == 0:
            return True
        else:
            print(f"       pip ошибка: {result.stderr[:200]}")
            return False
    except Exception as e:
        print(f"       pip ошибка: {e}")
        return False

def _create_nikto_conf(nikto_pl_path):
    """Создать nikto.conf из nikto.conf.default если его нет."""
    nikto_pl = Path(nikto_pl_path)
    program_dir = nikto_pl.parent
    conf_default = program_dir / 'nikto.conf.default'
    conf = program_dir / 'nikto.conf'

    if conf.exists():
        return

    if conf_default.exists():
        shutil.copy2(str(conf_default), str(conf))
        print("       nikto.conf создан из nikto.conf.default")
    else:
        print("       [!] nikto.conf.default не найден")

#ПАТЧ НА ПЕРЛ ДЛЯ NIKTO
def _patch_lw2_nonblock(nikto_pl_path):
    """
    Патч LW2.pm: отключить non-blocking connect на Windows.
    
    На Windows fcntl() не работает для сокетов, поэтому
    non-blocking connect в LW2.pm всегда падает с ошибкой
    "Операция на незаблокированном сокете не может быть завершена немедленно".
    
    Патч добавляет $LW_NONBLOCK_CONNECT = 0; в блок else (Win32).
    """
    nikto_pl = Path(nikto_pl_path)
    plugins_dir = nikto_pl.parent / 'plugins'
    lw2_path = plugins_dir / 'LW2.pm'

    if not lw2_path.exists():
        print("       [!] LW2.pm не найден — пропускаю патч")
        return

    content = lw2_path.read_text(encoding='utf-8')

    # Проверить — уже пропатчен?
    if 'LW_NONBLOCK_CONNECT = 0' in content and 'fcntl' in content.split('LW_NONBLOCK_CONNECT = 0')[0].split('Win32')[-1]:
        # Грубая проверка — если уже есть в Windows-блоке
        pass

    # Ищем точный паттерн из LW2.pm:
    #     else {
    #         # taken from Winsock2.h
    #         *EINPROGRESS = sub { 10036 };
    #         *EWOULDBLOCK = sub { 10035 };
    #     }
    
    old_block = (
        "        *EINPROGRESS = sub { 10036 };\n"
        "        *EWOULDBLOCK = sub { 10035 };\n"
        "    }"
    )
    
    new_block = (
        "        *EINPROGRESS = sub { 10036 };\n"
        "        *EWOULDBLOCK = sub { 10035 };\n"
        "\n"
        "        # fcntl() doesn't work for sockets on Windows,\n"
        "        # so non-blocking connect is broken - disable it\n"
        "        $LW_NONBLOCK_CONNECT = 0;\n"
        "    }"
    )

    if old_block in content and '$LW_NONBLOCK_CONNECT = 0' not in content.split('EWOULDBLOCK')[1].split('}')[0]:
        content = content.replace(old_block, new_block, 1)
        lw2_path.write_text(content, encoding='utf-8')
        print("       LW2.pm пропатчен: отключён non-blocking connect (Windows fix)")
    elif '$LW_NONBLOCK_CONNECT = 0' in content:
        print("       LW2.pm уже пропатчен")
    else:
        print("       [!] LW2.pm: паттерн не найден — патч вручную")
        print("       Добавьте '$LW_NONBLOCK_CONNECT = 0;' после строки '*EWOULDBLOCK = sub { 10035 };'")

# УСТАНОВКА NIKTO:
def install_nikto(name, config):
    url = config['url']
    archive_path = TOOLS_DIR / 'nikto.zip'

    if not smart_download(url, archive_path, name):
        return False

    extract_dir = TOOLS_DIR / 'nikto_temp'
    if extract_dir.exists():
        shutil.rmtree(extract_dir, ignore_errors=True)
    extract_dir.mkdir(exist_ok=True)

    if not extract_zip(archive_path, extract_dir):
        return False

    target_dir = TOOLS_DIR / 'nikto'
    if target_dir.exists():
        shutil.rmtree(target_dir, ignore_errors=True)

    src_dir = extract_dir / 'nikto-master'
    if src_dir.exists():
        shutil.move(str(src_dir), str(target_dir))
    else:
        shutil.move(str(extract_dir), str(target_dir))

    nikto_pl = None
    for root, dirs, files in os.walk(target_dir):
        for f in files:
            if f == 'nikto.pl':
                nikto_pl = Path(root) / f
                break
        if nikto_pl:
            break

    if nikto_pl:
        # Создать .bat с путём к perl из tools/
        perl = find_perl()
        if perl:
            bat_content = f'@echo off\n"{perl}" "{nikto_pl}" %*\n'
        else:
            bat_content = f'@echo off\nperl "{nikto_pl}" %*\n'

        bat_path = target_dir / 'nikto.bat'
        bat_path.write_text(bat_content)
        print(f"       nikto.pl найден: {nikto_pl}")

        # Создать nikto.conf из default
        _create_nikto_conf(nikto_pl)

        # Патч LW2.pm для Windows
        if sys.platform == 'win32':
            _patch_lw2_nonblock(nikto_pl)

        # Установить Perl если нет
        if not perl:
            print("       [!] Perl не установлен — будет предложено позже")

    shutil.rmtree(extract_dir, ignore_errors=True)
    archive_path.unlink(missing_ok=True)

    return nikto_pl is not None

def install_tool(name, config):
    tool_type = config.get('type', 'zip')
    installers = {
        'zip': install_zip_tool,
        'exe': install_exe_tool,
        'pip': install_pip_tool,
        'nikto_special': install_nikto,
        'masscan_special': install_masscan,
    }
    installer = installers.get(tool_type)
    if installer:
        return installer(name, config)
        print(f"       Неизвестный тип: {tool_type}")
    return False


# ═══════════════════════════════════════════════════════════════════
#  PATH
# ═══════════════════════════════════════════════════════════════════

def get_tools_bin_paths():
    paths = set()
    if not TOOLS_DIR.exists():
        return []
    paths.add(str(TOOLS_DIR))
    for sub in TOOLS_DIR.iterdir():
        if sub.is_dir():
            paths.add(str(sub))
            for subsub in sub.iterdir():
                if subsub.is_dir():
                    paths.add(str(subsub))
    return list(paths)


def add_tools_to_path():
    paths = get_tools_bin_paths()

    # Добавить Perl в PATH если установлен в tools/
    perl = find_perl()
    if perl:
        perl_bin = str(Path(perl).parent)
        if perl_bin not in paths:
            paths.append(perl_bin)
        # Дополнительные пути Strawberry Perl
        perl_root = Path(perl).parent.parent
        for extra in ['bin', 'site/bin', 'vendor/bin']:
            extra_path = str(perl_root / extra)
            if Path(extra_path).exists() and extra_path not in paths:
                paths.append(extra_path)

    current = os.environ.get('PATH', '')
    for p in paths:
        if p not in current:
            current = p + os.pathsep + current
    os.environ['PATH'] = current

def _update_nikto_bat():
    """Обновить nikto.bat с правильным путём к Perl."""
    perl = find_perl()
    if not perl:
        return

    nikto_dir = TOOLS_DIR / 'nikto'
    if not nikto_dir.exists():
        return

    # Найти nikto.pl
    nikto_pl = None
    for root, dirs, files in os.walk(nikto_dir):
        for f in files:
            if f == 'nikto.pl':
                nikto_pl = str(Path(root) / f)
                break
        if nikto_pl:
            break

    if not nikto_pl:
        return

    bat_path = nikto_dir / 'nikto.bat'
    bat_path.write_text(f'@echo off\n"{perl}" "{nikto_pl}" %*\n')
    print(f"       nikto.bat обновлён: использует {perl}")

# ═══════════════════════════════════════════════════════════════════
#  Главная функция
# ═══════════════════════════════════════════════════════════════════

def check_and_install_all(auto_install=True):
    """Проверить и установить все инструменты."""
    print()
    print("  ========================================")
    print("       Проверка инструментов")
    print("  ========================================")
    print()

    add_tools_to_path()

    results = {}
    need_install = []

    # ── Фаза 1: проверка инструментов ──
    for name, config in TOOLS.items():
        check_name = config.get('check', name)
        if is_tool_available(check_name):
            path = get_tool_path(check_name)
            print_status(name, 'ok', f'Найден: {path}')
            results[name] = True
        else:
            need_install.append(name)
            results[name] = False

    # ── Фаза 1.5: проверка зависимостей компонентов ──
    if sys.platform == 'win32':

        # Npcap для Nmap
        if results.get('nmap', False):
            if is_npcap_installed():
                print_status('npcap', 'ok', 'Установлен (компонент Nmap)')
            else:
                print_status('npcap', 'warn', 'Не установлен (опционально)')
                print_npcap_warning()

        # libwinpthread-1.dll для Masscan
        if results.get('masscan', False):
            if is_masscan_dll_present():
                print_status('libwinpthread-1.dll', 'ok',
                             'Найден (компонент Masscan)')
            else:
                print_status('libwinpthread-1.dll', 'warn',
                             'Не найден (Masscan не запустится)')
                print_masscan_dll_warning()

               # Perl для Nikto
        if results.get('nikto', False):
            perl = find_perl()
            if perl:
                print_status('perl', 'ok', f'Найден: {perl} (компонент Nikto)')
            else:
                print_status('perl', 'warn', 'Не установлен (Nikto не будет работать)')
                print()
                print("  ╔══════════════════════════════════════════════════════════╗")
                print("  ║   ! Perl не установлен !                                 ║")
                print("  ║                                                          ║")
                print("  ║  Perl необходим для работы Nikto.                        ║")
                print("  ║  Будет скачан Strawberry Perl portable (~350 MB)         ║")
                print("  ║  в папку tools\\perl\\ (не затрагивает систему).           ║")
                print("  ╚══════════════════════════════════════════════════════════╝")
                print()

                while True:
                    try:
                        answer = input("  Установить Strawberry Perl? [y/n]: ").strip().lower()
                    except (EOFError, KeyboardInterrupt):
                        answer = 'n'
                        print()

                    if answer in ('y', 'yes', 'д', 'да', ''):
                        print()
                        if install_perl_portable():
                            print_status('perl', 'ok', 'Strawberry Perl установлен!')
                            # Обновить nikto.bat с путём к perl
                            _update_nikto_bat()
                        else:
                            print_status('perl', 'fail', 'Не удалось установить')
                            print()
                            print("  Установите вручную: https://strawberryperl.com/")
                            print("  Скачайте portable .zip и распакуйте в tools\\perl\\")
                            print()
                        break
                    elif answer in ('n', 'no', 'н', 'нет'):
                        print()
                        print("  [*] Пропущено. Nikto будет недоступен до установки Perl.")
                        print("  [*] Вручную: https://strawberryperl.com/ → portable .zip → tools\\perl\\")
                        print()
                        break
                    else:
                        print("  Введите y (да) или n (нет)")

    if not need_install:
        print()
        print("  [+] Все инструменты установлены!")
        print()
        return results

    # ── Фаза 2: показать что не хватает ──
    print()
    print("  ----------------------------------------")
    print(f"  Не найдено: {len(need_install)} инструмент(ов)")
    print("  ----------------------------------------")
    print()

    for name in need_install:
        config = TOOLS[name]
        tool_type = config.get('type', 'zip')
        label = name.upper()

        if tool_type == 'pip':
            source = f"pip install {config.get('pip_package', name)}"
        elif tool_type == 'masscan_special':
            source = "winget/choco/ручная сборка (нет готового .exe)"
        elif tool_type == 'nikto_special':
            source = config.get('url', '') + "  (требует Perl)"
        else:
            source = config.get('url', '???')

        print(f"    {label}")
        print(f"      Источник: {source}")
        print()

    print("  Инструменты будут загружены в папку tools/")
    print("  и НЕ будут устанавливаться в систему.")
    print()

    # Запрос у пользователя
    while True:
        try:
            answer = input("  Скачать отсутствующие инструменты? [y/n]: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = 'n'
            print()

        if answer in ('y', 'yes', 'д', 'да', ''):
            do_install = True
            break
        elif answer in ('n', 'no', 'н', 'нет'):
            do_install = False
            break
        else:
            print("  Введите y (да) или n (нет)")

    if not do_install:
        print()
        print("  [*] Загрузка пропущена.")
        print("  [*] Сканеры без инструментов будут пропускаться.")
        print()
        return results

    # ── Фаза 3: установка ──
    print()
    print("  Начинаю загрузку...")
    print()

    for name in need_install:
        config = TOOLS[name]
        print_status(name, 'download', 'Устанавливаю...')

        success = False
        try:
            success = install_tool(name, config)
        except Exception as e:
            print(f"       Ошибка: {e}")

        if success:
            print_status(name, 'ok', 'Установлен!')
            results[name] = True
        else:
            print_status(name, 'fail', 'Не удалось (можно установить вручную)')
            results[name] = False

    add_tools_to_path()

    # ── Фаза 3.5: повторная проверка зависимостей после установки ──
    if sys.platform == 'win32':
        print()

        if results.get('nmap', False) and not is_npcap_installed():
            print_npcap_warning()

        if results.get('masscan', False) and not is_masscan_dll_present():
            print_masscan_dll_warning()

    print()
    installed = sum(1 for v in results.values() if v)
    total = len(results)
    print(f"  [+] Готово: {installed}/{total} инструментов")
    print()

    return results


if __name__ == '__main__':
    check_and_install_all(auto_install=True)
