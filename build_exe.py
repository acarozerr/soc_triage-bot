"""PyInstaller ile SOC-Triage uygulamasını derler (çıktı: dist/).

Kullanım:  python build_exe.py
Windows'ta tek dosya SOC-Triage.exe, macOS'ta SOC-Triage.app üretir.
"""
import sys
from pathlib import Path

import PyInstaller.__main__

ROOT = Path(__file__).resolve().parent

EXCLUDES = [
    "PySide6.QtWebEngineCore", "PySide6.QtWebEngineWidgets", "PySide6.QtQuick",
    "PySide6.QtQml", "PySide6.Qt3DCore", "PySide6.QtMultimedia",
    "PySide6.QtPdf", "PySide6.QtCharts", "PySide6.QtDataVisualization",
    "tkinter",
]


def main():
    is_win = sys.platform == "win32"
    is_mac = sys.platform == "darwin"
    args = [
        str(ROOT / "desktop_app.py"),
        "--name", "SOC-Triage",
        "--windowed",
        "--noconfirm",
        "--clean",
        "--distpath", str(ROOT / "dist"),
        "--workpath", str(ROOT / "build"),
        "--specpath", str(ROOT / "build"),
        "--collect-data", "qtawesome",
        "--collect-submodules", "keyring",
    ]
    if is_win:
        args += ["--onefile", "--hidden-import", "win32ctypes.core"]
    elif is_mac:
        args += ["--onedir", "--osx-bundle-identifier", "com.acarozerr.soc-triage"]
    else:
        args += ["--onefile"]
    for mod in EXCLUDES:
        args += ["--exclude-module", mod]
    PyInstaller.__main__.run(args)


if __name__ == "__main__":
    main()
