@echo off
chcp 65001 >nul
echo ========================================
echo  Perimeter Scanner — Сборка EXE
echo ========================================
echo.

if not exist ".venv\Scripts\activate.bat" (
    echo [*] Создание venv...
    py -m venv .venv
)
call .venv\Scripts\activate.bat

echo [*] Установка зависимостей...
pip install -r requirements.txt -q
pip install pyinstaller -q

echo [*] Предварительная загрузка инструментов...
python -c "from tools_installer import check_and_install_all; check_and_install_all()"

echo [*] Миграции...
python manage.py makemigrations scanning 2>nul
python manage.py migrate --run-syncdb

echo [*] Сборка EXE...
pyinstaller build_exe.spec --clean

echo [*] Копирование данных...
xcopy /E /I /Y templates dist\PerimeterScanner\templates
xcopy /E /I /Y static dist\PerimeterScanner\static
xcopy /E /I /Y tools dist\PerimeterScanner\tools
if not exist "dist\PerimeterScanner\data" mkdir dist\PerimeterScanner\data
if not exist "dist\PerimeterScanner\logs" mkdir dist\PerimeterScanner\logs

echo.
echo ========================================
echo  ГОТОВО: dist\PerimeterScanner\
echo  Запуск: PerimeterScanner.exe
echo ========================================
pause
