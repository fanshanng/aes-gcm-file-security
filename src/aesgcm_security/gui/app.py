"""Application bootstrap for PySide6 GUI."""

from __future__ import annotations

import sys

from PySide6.QtGui import QFont
from PySide6.QtWidgets import QApplication

from .main_window import MainWindow


def run_gui(argv: list[str] | None = None) -> int:
    app = QApplication.instance()
    owns_app = False
    if app is None:
        app = QApplication(argv if argv is not None else sys.argv)
        owns_app = True
    app.setStyle("Fusion")
    app.setFont(QFont("Microsoft YaHei UI", 9))
    app.setApplicationName("AES-GCM File Security")
    app.setApplicationVersion("1.0.0")
    window = MainWindow(show_modal_dialogs=True)
    window.show()
    if owns_app:
        return app.exec()
    return 0
