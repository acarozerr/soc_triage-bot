@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "PY="
where py >nul 2>&1 && set "PY=py -3"
if not defined PY (
    where python >nul 2>&1 && set "PY=python"
)

if not exist "venv\Scripts\python.exe" (
    if not defined PY (
        echo [HATA] Python bulunamadi.
        echo Lutfen https://www.python.org adresinden Python 3 kurun ve kurulumda
        echo "Add python.exe to PATH" kutusunu isaretleyin. Sonra bu dosyayi tekrar calistirin.
        pause
        exit /b 1
    )
    echo [*] Sanal ortam olusturuluyor, bu islem birkac dakika surebilir...
    %PY% -m venv venv
    if errorlevel 1 (
        echo [HATA] Sanal ortam olusturulamadi.
        pause
        exit /b 1
    )
)

fc /b requirements.txt venv\.req_installed >nul 2>&1
if errorlevel 1 (
    echo [*] Gerekli paketler kuruluyor, lutfen bekleyin...
    venv\Scripts\python -m pip install --upgrade pip >nul 2>&1
    venv\Scripts\python -m pip install -r requirements.txt
    if errorlevel 1 (
        echo [HATA] Paket kurulumu basarisiz oldu. Internet baglantinizi kontrol edin.
        pause
        exit /b 1
    )
    copy /y requirements.txt venv\.req_installed >nul
)

echo [*] SOC Triage baslatiliyor...
start "" venv\Scripts\pythonw.exe desktop_app.py
endlocal
