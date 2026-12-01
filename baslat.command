#!/bin/bash
cd "$(dirname "$0")" || exit 1

if ! command -v python3 >/dev/null 2>&1; then
    echo "[HATA] Python 3 bulunamadı."
    echo "Lütfen https://www.python.org adresinden Python 3 kurun ve bu dosyayı tekrar çalıştırın."
    read -n 1 -s -r -p "Çıkmak için bir tuşa basın..."
    exit 1
fi

if [ ! -x venv/bin/python ]; then
    echo "[*] Sanal ortam oluşturuluyor, bu işlem birkaç dakika sürebilir..."
    if ! python3 -m venv venv; then
        echo "[HATA] Sanal ortam oluşturulamadı."
        read -n 1 -s -r -p "Çıkmak için bir tuşa basın..."
        exit 1
    fi
fi

if ! cmp -s requirements.txt venv/.req_installed; then
    echo "[*] Gerekli paketler kuruluyor, lütfen bekleyin..."
    venv/bin/python -m pip install --upgrade pip >/dev/null 2>&1
    if ! venv/bin/python -m pip install -r requirements.txt; then
        echo "[HATA] Paket kurulumu başarısız oldu. İnternet bağlantınızı kontrol edin."
        read -n 1 -s -r -p "Çıkmak için bir tuşa basın..."
        exit 1
    fi
    cp requirements.txt venv/.req_installed
fi

echo "[*] SOC Triage başlatılıyor..."
exec venv/bin/python desktop_app.py
