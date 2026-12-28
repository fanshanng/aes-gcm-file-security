"""Standalone Windows PyInstaller onedir build script."""

from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

EXCLUDED_MODULES = [
    "pytest",
    "PySide6.QtWebEngineCore",
    "PySide6.QtWebEngineWidgets",
    "PySide6.QtWebChannel",
    "PySide6.QtPdf",
    "PySide6.QtPdfWidgets",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtQuickWidgets",
    "PySide6.QtMultimedia",
    "PySide6.QtNetwork",
    "PySide6.QtSql",
    "PySide6.QtTest",
    "tkinter",
]


def main() -> int:
    build_root = ROOT / "build"
    work_path = build_root / "pyinstaller"
    dist_path = ROOT / "dist"
    cmd = [
        sys.executable,
        "-B",
        "-m",
        "PyInstaller",
        "--onedir",
        "--windowed",
        "--noconfirm",
        "--name",
        "aesgcm-file-security",
        "--paths",
        str(ROOT / "src"),
        "--workpath",
        str(work_path),
        "--distpath",
        str(dist_path),
        "--specpath",
        str(build_root),
    ]
    for mod in EXCLUDED_MODULES:
        cmd.extend(["--exclude-module", mod])
    cmd.append(str(ROOT / "scripts/pyinstaller_entry.py"))
    proc = subprocess.run(cmd, cwd=ROOT, check=False)
    if proc.returncode != 0:
        return proc.returncode

    exe_path = dist_path / "aesgcm-file-security" / "aesgcm-file-security.exe"
    selftest_dir = build_root / "selftest-tmp"
    env = os.environ.copy()
    env["QT_QPA_PLATFORM"] = "offscreen"
    check = subprocess.run(
        [str(exe_path), "--self-test", "--work-dir", str(selftest_dir)],
        cwd=ROOT,
        env=env,
        check=False,
    )
    return check.returncode


if __name__ == "__main__":
    raise SystemExit(main())
