# SOC Triage Bot

Splunk veya Wazuh'tan (ya da elle girilen) IP adreslerini toplar, AbuseIPDB ve VirusTotal ile puanlar
ve her birini CRITICAL / SUSPICIOUS / CLEAN / ERROR olarak etiketler. Sonuçlar panelde görünür;
TXT, IoC-JSON ve CSV raporları dışa aktarılır, kritik bulgular için masaüstü bildirimi gönderilir.

## Hazır sürümü indir

[Releases sayfasından](https://github.com/acarozerr/soc_triage-bot/releases) işletim sisteminize uygun zip dosyasını indirin.

- **Windows:** `SOC-Triage-windows.zip` dosyasını açın ve `SOC-Triage.exe` dosyasını çalıştırın.
  Uygulama imzasız olduğu için SmartScreen uyarısı çıkabilir: **Ek bilgi** → **Yine de çalıştır**.
- **macOS:** `SOC-Triage-macos.zip` dosyasını açın ve `SOC-Triage.app` uygulamasını çalıştırın
  (Apple Silicon / M serisi Mac'ler için derlenmiştir).
  Uygulama imzasız olduğu için ilk açılışta *"Apple could not verify…"* uyarısı çıkar:
  1. Uyarıyı **Bitti** ile kapatın.
  2. **Sistem Ayarları → Gizlilik ve Güvenlik** sayfasının en altındaki **Yine de Aç** butonuna basın
     ve şifrenizi girin.
  3. Uygulamayı tekrar açın. Sonraki açılışlarda uyarı çıkmaz.

  Alternatif olarak Terminal'de `xattr -dr com.apple.quarantine /Applications/SOC-Triage.app`
  komutunu çalıştırabilirsiniz (yolu uygulamanın bulunduğu yere göre değiştirin).

## Kaynaktan çalıştır

Python 3 gerekir (Windows'ta kurulumda "Add python.exe to PATH" kutusunu işaretleyin).
Depoyu indirdikten sonra proje klasöründe:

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
