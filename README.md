# SOC Triage Bot

Splunk veya Wazuh'tan (ya da elle girilen) IP adreslerini toplar, AbuseIPDB ve VirusTotal ile puanlar
ve her birini CRITICAL / SUSPICIOUS / CLEAN / ERROR olarak etiketler. Sonuçlar panelde görünür;
TXT, IoC-JSON ve CSV raporları dışa aktarılır, kritik bulgular için masaüstü bildirimi gönderilir.

## Hazır sürümü indir

[Releases sayfasından](https://github.com/acarozerr/soc_triage-bot/releases) işletim sisteminize uygun zip dosyasını indirin.

- **Windows:** `SOC-Triage-windows.zip` dosyasını açın ve `SOC-Triage.exe` dosyasını çalıştırın.
  Uygulama imzasız olduğu için SmartScreen uyarısı çıkabilir: **Ek bilgi** → **Yine de çalıştır**.
- **macOS:** `SOC-Triage-macos.zip` dosyasını açın, `SOC-Triage.app` üzerine sağ tıklayıp **Aç** deyin
  (imzasız olduğu için Gatekeeper ilk açılışta onay ister).

## Kaynaktan çalıştır

Python 3 gerekir (Windows'ta kurulumda "Add python.exe to PATH" kutusunu işaretleyin).
Depoyu indirin ve:

- **Windows:** `baslat.bat` dosyasına çift tıklayın.
- **macOS:** `baslat.command` dosyasına çift tıklayın (gerekirse `chmod +x baslat.command`).

İlk çalıştırmada sanal ortam oluşturulur ve bağımlılıklar kurulur; sonraki açılışlar hızlıdır.

Elle çalıştırmak için:

```powershell
python -m venv venv
venv\Scripts\python -m pip install -r requirements.txt
venv\Scripts\python desktop_app.py          # arayüz
venv\Scripts\python main.py ips.txt         # komut satırı: dosyadaki IP'leri tara
```

macOS/Linux'ta `venv/bin/python` kullanın.

## Exe'yi kendin derle

```powershell
venv\Scripts\python -m pip install -r requirements-build.txt
venv\Scripts\python build_exe.py
```

Windows'ta `dist\SOC-Triage.exe`, macOS'ta `dist/SOC-Triage.app` üretilir.

## Yeni sürüm yayınla

```
git tag v1.0.0
git push origin v1.0.0
```

GitHub Actions Windows ve macOS sürümlerini derleyip Releases sayfasına ekler.

## Ayarlar

API anahtarları ve entegrasyon bilgileri uygulama içinden girilir. Gizli değerler işletim sisteminin
anahtar kasasında, diğer ayarlar ve raporlar `~/.soar_triage` klasöründe saklanır.
