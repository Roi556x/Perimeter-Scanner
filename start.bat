@echo off
chcp 65001 >nul
title Perimeter Scanner

:: Проверка Python
py --version >nul 2>&1
if errorlevel 1 (
    python --version >nul 2>&1
    if errorlevel 1 (
        echo  [!] Python не найден!
        echo  [!] Скачайте: https://python.org/downloads/
        echo  [!] При установке отметьте "Add Python to PATH"
        echo.
        pause
        exit /b 1
    )
    set PYTHON=python
) else (
    set PYTHON=py
)

:: Первый запуск — создание venv
if not exist ".venv\Scripts\activate.bat" (
    echo  [*] Первый запуск — настройка окружения...
    echo.
    %PYTHON% -m venv .venv
    if errorlevel 1 (
        echo  [!] Ошибка создания виртуального окружения
        pause
        exit /b 1
    )
    call .venv\Scripts\activate.bat
    echo  [*] Установка зависимостей...
    pip install -r requirements.txt -q
    echo  [+] Зависимости установлены
    echo.
) else (
    call .venv\Scripts\activate.bat
)

:: Запуск (всё остальное делает launcher.py)
python launcher.py

pause
