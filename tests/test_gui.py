"""Tests for PySide6 MainWindow, QThread worker, cancel, closeEvent, and sanitization."""

from __future__ import annotations

import os
from pathlib import Path
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication
import pytest

from aesgcm_security.constants import CHUNK_SIZE_V1
from aesgcm_security.gui.main_window import MainWindow, suggest_default_output_path


@pytest.fixture(scope="module")
def qapp() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    return app  # type: ignore[return-value]


def _wait_until_idle(app: QApplication, win: MainWindow, timeout_s: float = 15.0) -> None:
    deadline = time.monotonic() + timeout_s
    while win.is_task_running and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)
    app.processEvents()
    assert not win.is_task_running, "GUI background QThread did not finish within timeout"


def test_gui_default_output_suggestions() -> None:
    p = Path("D:/project/sample.pdf")
    assert suggest_default_output_path(p, "encrypt") == Path("D:/project/sample.pdf.agcm")
    enc_p = Path("D:/project/sample.pdf.agcm")
    assert suggest_default_output_path(enc_p, "decrypt") == Path("D:/project/sample.pdf")


def test_gui_encrypt_decrypt_roundtrip_and_no_secret_leak(
    qapp: QApplication, tmp_path: Path
) -> None:
    win = MainWindow(show_modal_dialogs=False)
    win.show()
    qapp.processEvents()

    src = tmp_path / "gui_plain.bin"
    enc = tmp_path / "gui_plain.bin.agcm"
    dec = tmp_path / "gui_recovered.bin"
    payload = b"PySide6 QThread Background Crypto Test!\n" * 1024
    src.write_bytes(payload)
    secret_pw = "SuperSecret-GUI-Pass#9988"

    # 1. Mismatched confirm password rejected before starting thread
    win.encrypt_radio.setChecked(True)
    win.input_edit.setText(str(src))
    win.output_edit.setText(str(enc))
    win.password_edit.setText(secret_pw)
    win.confirm_edit.setText("MismatchPass")
    win._start_task()
    assert win.last_outcome is not None
    assert win.last_outcome["status"] == "validation_rejected"
    assert not enc.exists()

    # 2. Valid encryption on background QThread
    win.confirm_edit.setText(secret_pw)
    win._start_task()
    _wait_until_idle(qapp, win)
    assert win.last_outcome is not None
    assert win.last_outcome["status"] == "succeeded"
    assert enc.is_file()
    assert secret_pw not in win.log_view.toPlainText()
    assert secret_pw not in win.phase_label.text()

    # 3. Wrong password decryption -> sanitized error, no partial file, no leaked secret
    win.decrypt_radio.setChecked(True)
    qapp.processEvents()
    win.input_edit.setText(str(enc))
    win.output_edit.setText(str(dec))
    wrong_pw = "WrongSecret-DoNotLeak#777"
    win.password_edit.setText(wrong_pw)
    win._start_task()
    _wait_until_idle(qapp, win)
    assert win.last_outcome is not None
    assert win.last_outcome["status"] == "failed"
    assert win.last_outcome["category"] == "authentication_failed"
    assert not dec.exists()
    assert wrong_pw not in win.log_view.toPlainText()

    # 4. Correct password decryption
    win.password_edit.setText(secret_pw)
    win._start_task()
    _wait_until_idle(qapp, win)
    assert win.last_outcome is not None
    assert win.last_outcome["status"] == "succeeded"
    assert dec.read_bytes() == payload
    win.close()


def test_gui_output_exists_refusal_and_cancel_lifecycle(
    qapp: QApplication, tmp_path: Path
) -> None:
    win = MainWindow(show_modal_dialogs=False)
    win.show()
    qapp.processEvents()

    src = tmp_path / "multi_chunk.bin"
    enc = tmp_path / "multi_chunk.bin.agcm"
    src.write_bytes(b"M" * (3 * CHUNK_SIZE_V1 + 500))

    # Pre-existing target file refused without overwriting
    enc.write_bytes(b"keep-existing-target")
    win.encrypt_radio.setChecked(True)
    win.input_edit.setText(str(src))
    win.output_edit.setText(str(enc))
    win.password_edit.setText("GuiCancelPass#1")
    win.confirm_edit.setText("GuiCancelPass#1")
    assert "已存在" in win.path_hint_label.text()
    win._start_task()
    _wait_until_idle(qapp, win)
    assert win.last_outcome is not None
    assert win.last_outcome["category"] == "output_exists"
    assert enc.read_bytes() == b"keep-existing-target"
    enc.unlink()

    # Start multi-chunk encryption with high-security Profile 3 (~450ms KDF) & immediately request cancel
    idx_p3 = win.kdf_combo.findData(3)
    win.kdf_combo.setCurrentIndex(idx_p3)
    win._start_task()
    assert win.is_task_running
    win._request_cancel()
    _wait_until_idle(qapp, win)
    assert win.last_outcome is not None
    assert win.last_outcome["status"] == "cancelled"
    assert not enc.exists()
    assert list(tmp_path.glob(".aesgcm-tmp-*.part")) == []

    # Start again and trigger window closeEvent while running -> gracefully cancels & closes
    win._start_task()
    assert win.is_task_running
    win.close()  # Must defer closing and trigger cooperative cancel without hanging
    _wait_until_idle(qapp, win)
    assert not enc.exists()
    assert list(tmp_path.glob(".aesgcm-tmp-*.part")) == []
