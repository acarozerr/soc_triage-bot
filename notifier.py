import os
import subprocess
import platform

# Metinler script'in içine yapıştırılmaz; argüman / ortam değişkeni olarak geçirilir.
# Böylece API'den gelen (ör. ISP adı) tırnak içeren veriler komut enjeksiyonuna yol açamaz.

_MACOS_SCRIPT = """
on run argv
    display notification (item 3 of argv) with title (item 1 of argv) subtitle (item 2 of argv) sound name "Basso"
end run
"""

# Windows PowerShell 5.1 ile gelen WinRT toast API'si; ek modül gerektirmez.
_WINDOWS_SCRIPT = r"""
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
$xml = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText04)
$nodes = $xml.GetElementsByTagName('text')
$nodes.Item(0).AppendChild($xml.CreateTextNode($env:SOAR_TITLE)) | Out-Null
$nodes.Item(1).AppendChild($xml.CreateTextNode($env:SOAR_SUBTITLE)) | Out-Null
$nodes.Item(2).AppendChild($xml.CreateTextNode($env:SOAR_MESSAGE)) | Out-Null
$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)
$appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show($toast)
"""


def send_macos_notification(title: str, subtitle: str, message: str):
    """macOS yerel bildirim merkezine sesli bildirim gönderir."""
    try:
        subprocess.run(
            ["osascript", "-e", _MACOS_SCRIPT, str(title), str(subtitle), str(message)],
            check=True, timeout=10,
        )
    except Exception as e:
        print(f"[-] Bildirim hatası: {e}")


def send_windows_notification(title: str, subtitle: str, message: str):
    """Windows bildirim merkezine toast bildirimi gönderir."""
    env = dict(os.environ, SOAR_TITLE=str(title), SOAR_SUBTITLE=str(subtitle), SOAR_MESSAGE=str(message))
    try:
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command", _WINDOWS_SCRIPT],
            env=env, check=True, timeout=15, capture_output=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception as e:
        print(f"[-] Bildirim hatası: {e}")


def send_notification(title: str, subtitle: str, message: str):
    system = platform.system()
    if system == "Darwin":
        send_macos_notification(title, subtitle, message)
    elif system == "Windows":
        send_windows_notification(title, subtitle, message)
    # Diğer platformlarda sessizce atla


def notify_critical_threats(critical_ips: list):
    """Kritik IP tespit edildiğinde analiste gerçek tehdit detaylarını fırlatır."""
    if not critical_ips:
        return

    count = len(critical_ips)
    if count == 1:
        ip_info = critical_ips[0]
        title = "🚨 KRİTİK TEHDİT TESPİT EDİLDİ"
        subtitle = f"IP: {ip_info.get('ip')}"
        message = (
            f"Skor: %{ip_info.get('abuse_score')} | "
            f"Ülke: {ip_info.get('country', 'Bilinmiyor')} | "
            f"ISP: {ip_info.get('isp', 'Bilinmiyor')}"
        )
    else:
        sample_ips = ", ".join([str(item.get('ip')) for item in critical_ips[:2]])
        title = "🚨 ÇOKLU KRİTİK TEHDİT"
        subtitle = f"{count} adet kritik zararlı IP yakalandı!"
        message = f"Tespit edilenler: {sample_ips}... Detaylar için paneli inceleyin."

    send_notification(title, subtitle, message)
