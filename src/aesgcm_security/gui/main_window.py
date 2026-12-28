"""Minimalist PySide6 MainWindow for AES-GCM File Security System."""

from __future__ import annotations

import os
from pathlib import Path

from PySide6.QtCore import Qt, QThread
from PySide6.QtGui import QCloseEvent
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QRadioButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from ..constants import (
    DEFAULT_EXTENSION,
    DEFAULT_KDF_PROFILE_ID,
    PASSWORD_MAX_UTF8_BYTES,
)
from ..errors import PasswordPolicyError
from ..file_service import CancelController, FileOperationResult
from ..kdf import APPROVED_KDF_PROFILES, encode_password_utf8
from .worker import FileCryptoWorker, TaskRequest

_KDF_SHORT_LABELS: dict[int, str] = {
    1: "标准 (32 MiB)",
    2: "增强 (64 MiB)",
    3: "高强 (128 MiB)",
}

_STYLESHEET = """
QMainWindow, QWidget#centralWidget {
    background-color: #f8fafc;
    color: #0f172a;
}
QLabel {
    color: #334155;
    font-size: 13px;
}
QRadioButton {
    color: #0f172a;
    font-size: 13px;
    font-weight: 600;
    spacing: 6px;
}
QLineEdit, QComboBox {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 5px 9px;
    color: #0f172a;
    font-size: 13px;
    min-height: 22px;
}
QLineEdit:focus, QComboBox:focus {
    border: 1px solid #2563eb;
}
QLineEdit:disabled, QComboBox:disabled {
    background-color: #f1f5f9;
    color: #94a3b8;
}
QComboBox::drop-down {
    border: none;
    width: 24px;
}
QPushButton {
    background-color: #ffffff;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 5px 12px;
    color: #1e293b;
    font-size: 13px;
    min-height: 22px;
}
QPushButton:hover {
    background-color: #f1f5f9;
}
QPushButton:disabled {
    background-color: #f1f5f9;
    color: #94a3b8;
    border-color: #e2e8f0;
}
QPushButton#primaryBtn {
    background-color: #2563eb;
    border: 1px solid #2563eb;
    color: #ffffff;
    font-weight: 600;
}
QPushButton#primaryBtn:hover {
    background-color: #1d4ed8;
    border-color: #1d4ed8;
}
QPushButton#primaryBtn:disabled {
    background-color: #93c5fd;
    border-color: #93c5fd;
    color: #ffffff;
}
QProgressBar {
    background-color: #e2e8f0;
    border: none;
    border-radius: 3px;
    max-height: 6px;
    min-height: 6px;
}
QProgressBar::chunk {
    background-color: #2563eb;
    border-radius: 3px;
}
QTextEdit {
    background-color: #ffffff;
    border: 1px solid #e2e8f0;
    border-radius: 6px;
    padding: 6px 8px;
    color: #1e293b;
    font-size: 12.5px;
}
"""


def _format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    if num_bytes < 1024 * 1024:
        return f"{num_bytes / 1024:.2f} KiB"
    if num_bytes < 1024 * 1024 * 1024:
        return f"{num_bytes / (1024 * 1024):.2f} MiB"
    return f"{num_bytes / (1024 * 1024 * 1024):.3f} GiB"


def suggest_default_output_path(input_path: Path, mode: str) -> Path:
    """Suggest a non-colliding default target path for encrypt/decrypt modes."""
    if mode == "encrypt":
        return input_path.with_name(input_path.name + DEFAULT_EXTENSION)
    if input_path.name.lower().endswith(DEFAULT_EXTENSION) and len(input_path.name) > len(
        DEFAULT_EXTENSION
    ):
        base_name = input_path.name[: -len(DEFAULT_EXTENSION)]
        return input_path.with_name(base_name)
    return input_path.with_name(input_path.name + ".decrypted")


class MainWindow(QMainWindow):
    """Minimalist desktop interface decoupled from cryptographic and file primitives."""

    def __init__(self, *, show_modal_dialogs: bool = True) -> None:
        super().__init__()
        self._show_modal_dialogs = show_modal_dialogs
        self._thread: QThread | None = None
        self._worker: FileCryptoWorker | None = None
        self._cancel_controller: CancelController | None = None
        self._close_after_worker = False
        self.last_outcome: dict[str, object] | None = None

        self.setWindowTitle("AES-GCM 文件加密")
        self.setMinimumSize(500, 355)
        self.resize(560, 395)
        self.setStyleSheet(_STYLESHEET)
        self._build_ui()
        self._apply_mode_ui()
        self._update_password_byte_hint()
        self._update_path_conflict_hint()

    def _build_ui(self) -> None:
        central = QWidget(self)
        central.setObjectName("centralWidget")
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(10)

        # Mode switch row
        mode_row = QHBoxLayout()
        mode_row.setSpacing(18)
        mode_title = QLabel("模式")
        self.encrypt_radio = QRadioButton("加密")
        self.decrypt_radio = QRadioButton("解密")
        self.encrypt_radio.setChecked(True)
        self.encrypt_radio.toggled.connect(self._on_mode_toggled)
        mode_row.addWidget(mode_title)
        mode_row.addWidget(self.encrypt_radio)
        mode_row.addWidget(self.decrypt_radio)
        mode_row.addStretch(1)
        root.addLayout(mode_row)

        # Clean form grid
        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(8)
        grid.setColumnStretch(1, 1)

        # Row 0: Input file
        grid.addWidget(QLabel("输入文件"), 0, 0)
        self.input_edit = QLineEdit()
        self.input_edit.setPlaceholderText("选择输入文件")
        self.input_edit.textChanged.connect(self._update_path_conflict_hint)
        self.browse_input_btn = QPushButton("浏览")
        self.browse_input_btn.clicked.connect(self._browse_input_file)
        grid.addWidget(self.input_edit, 0, 1)
        grid.addWidget(self.browse_input_btn, 0, 2)

        # Row 1: Output file
        grid.addWidget(QLabel("输出文件"), 1, 0)
        self.output_edit = QLineEdit()
        self.output_edit.setPlaceholderText("输出文件路径")
        self.output_edit.textChanged.connect(self._update_path_conflict_hint)
        self.browse_output_btn = QPushButton("浏览")
        self.browse_output_btn.clicked.connect(self._browse_output_file)
        grid.addWidget(self.output_edit, 1, 1)
        grid.addWidget(self.browse_output_btn, 1, 2)

        # Row 2: Inline path warning (shown only when conflict/error exists)
        self.path_hint_label = QLabel("")
        self.path_hint_label.setWordWrap(True)
        self.path_hint_label.setVisible(False)
        grid.addWidget(self.path_hint_label, 2, 1, 1, 2)

        # Row 3: Password
        grid.addWidget(QLabel("口令"), 3, 0)
        self.password_edit = QLineEdit()
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.password_edit.setPlaceholderText("输入口令")
        self.password_edit.textChanged.connect(self._update_password_byte_hint)
        self.toggle_pw_btn = QPushButton("显示")
        self.toggle_pw_btn.setCheckable(True)
        self.toggle_pw_btn.toggled.connect(self._toggle_password_visibility)
        grid.addWidget(self.password_edit, 3, 1)
        grid.addWidget(self.toggle_pw_btn, 3, 2)

        # Row 4: Confirm password (encrypt only)
        self.confirm_label = QLabel("确认口令")
        self.confirm_edit = QLineEdit()
        self.confirm_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.confirm_edit.setPlaceholderText("再次输入口令")
        self.confirm_edit.textChanged.connect(self._update_password_byte_hint)
        grid.addWidget(self.confirm_label, 4, 0)
        grid.addWidget(self.confirm_edit, 4, 1, 1, 2)

        # Row 5: Inline password warning (shown only on mismatch or policy error)
        self.pw_hint_label = QLabel("")
        self.pw_hint_label.setVisible(False)
        grid.addWidget(self.pw_hint_label, 5, 1, 1, 2)

        # Row 6: KDF strength (encrypt only)
        self.kdf_label = QLabel("密钥强度")
        self.kdf_combo = QComboBox()
        for pid in sorted(APPROVED_KDF_PROFILES):
            self.kdf_combo.addItem(_KDF_SHORT_LABELS.get(pid, f"档位 {pid}"), pid)
        default_idx = self.kdf_combo.findData(DEFAULT_KDF_PROFILE_ID)
        if default_idx >= 0:
            self.kdf_combo.setCurrentIndex(default_idx)
        grid.addWidget(self.kdf_label, 6, 0)
        grid.addWidget(self.kdf_combo, 6, 1, 1, 2)

        root.addLayout(grid)

        # Action bar
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        self.start_btn = QPushButton("开始加密")
        self.start_btn.setObjectName("primaryBtn")
        self.start_btn.setMinimumHeight(34)
        self.start_btn.clicked.connect(self._start_task)

        self.cancel_btn = QPushButton("取消")
        self.cancel_btn.setMinimumHeight(34)
        self.cancel_btn.setEnabled(False)
        self.cancel_btn.clicked.connect(self._request_cancel)

        self.clear_btn = QPushButton("清空")
        self.clear_btn.setMinimumHeight(34)
        self.clear_btn.clicked.connect(self._clear_sensitive_and_status)

        btn_row.addWidget(self.start_btn, 3)
        btn_row.addWidget(self.cancel_btn, 1)
        btn_row.addWidget(self.clear_btn, 1)
        root.addLayout(btn_row)

        # Slim progress + single-line status
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 1000)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        root.addWidget(self.progress_bar)

        self.phase_label = QLabel("就绪")
        self.phase_label.setStyleSheet("color: #475569; font-size: 12px;")
        root.addWidget(self.phase_label)

        self.log_view = QTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setFixedHeight(56)
        self.log_view.setPlaceholderText("执行结果将在此显示")
        root.addWidget(self.log_view)
        root.addStretch(1)

    @property
    def current_mode(self) -> str:
        return "encrypt" if self.encrypt_radio.isChecked() else "decrypt"

    @property
    def is_task_running(self) -> bool:
        return self._thread is not None and self._thread.isRunning()

    def _on_mode_toggled(self) -> None:
        self._apply_mode_ui()
        in_text = self.input_edit.text().strip()
        if in_text:
            in_path = Path(in_text)
            if in_path.exists() and in_path.is_file():
                self.output_edit.setText(str(suggest_default_output_path(in_path, self.current_mode)))
        self._update_password_byte_hint()
        self._update_path_conflict_hint()

    def _apply_mode_ui(self) -> None:
        is_enc = self.current_mode == "encrypt"
        self.confirm_label.setVisible(is_enc)
        self.confirm_edit.setVisible(is_enc)
        self.kdf_label.setVisible(is_enc)
        self.kdf_combo.setVisible(is_enc)
        self.start_btn.setText("开始加密" if is_enc else "开始解密")

    def _toggle_password_visibility(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self.password_edit.setEchoMode(mode)
        self.confirm_edit.setEchoMode(mode)
        self.toggle_pw_btn.setText("隐藏" if checked else "显示")

    def _browse_input_file(self) -> None:
        filter_str = (
            "所有文件 (*.*)"
            if self.current_mode == "encrypt"
            else f"AGCM 加密文件 (*{DEFAULT_EXTENSION});;所有文件 (*.*)"
        )
        chosen, _ = QFileDialog.getOpenFileName(self, "选择输入文件", "", filter_str)
        if chosen:
            in_path = Path(chosen)
            self.input_edit.setText(str(in_path))
            self.output_edit.setText(str(suggest_default_output_path(in_path, self.current_mode)))

    def _browse_output_file(self) -> None:
        initial = self.output_edit.text().strip()
        filter_str = (
            f"AGCM 加密文件 (*{DEFAULT_EXTENSION});;所有文件 (*.*)"
            if self.current_mode == "encrypt"
            else "所有文件 (*.*)"
        )
        chosen, _ = QFileDialog.getSaveFileName(
            self,
            "选择输出路径",
            initial,
            filter_str,
            options=QFileDialog.Option.DontConfirmOverwrite,
        )
        if chosen:
            self.output_edit.setText(str(Path(chosen)))

    def _set_path_warning(self, text: str, color: str = "#b91c1c") -> None:
        if not text:
            self.path_hint_label.clear()
            self.path_hint_label.setVisible(False)
            return
        self.path_hint_label.setText(text)
        self.path_hint_label.setStyleSheet(f"color: {color}; font-size: 12px;")
        self.path_hint_label.setVisible(True)

    def _update_path_conflict_hint(self) -> None:
        in_str = self.input_edit.text().strip()
        out_str = self.output_edit.text().strip()
        if not in_str and not out_str:
            self._set_path_warning("")
            return
        if in_str:
            in_p = Path(os.path.abspath(in_str))
            if not in_p.exists():
                self._set_path_warning("输入文件不存在")
                return
            if in_p.is_dir():
                self._set_path_warning("输入路径不能是目录")
                return
        if out_str:
            out_p = Path(os.path.abspath(out_str))
            if in_str and os.path.normcase(os.path.abspath(in_str)) == os.path.normcase(str(out_p)):
                self._set_path_warning("输出路径不能与输入文件相同")
                return
            if os.path.lexists(out_p):
                self._set_path_warning("目标输出文件已存在（默认拒绝覆盖）", "#c2410c")
                return
            if not out_p.parent.exists():
                self._set_path_warning("输出目录不存在")
                return
        self._set_path_warning("")

    def _update_password_byte_hint(self) -> None:
        pw = self.password_edit.text()
        if not pw:
            self.pw_hint_label.clear()
            self.pw_hint_label.setVisible(False)
            return
        try:
            encoded = encode_password_utf8(pw)
        except PasswordPolicyError as exc:
            self.pw_hint_label.setText(str(exc))
            self.pw_hint_label.setStyleSheet("color: #b91c1c; font-size: 12px;")
            self.pw_hint_label.setVisible(True)
            return

        if self.current_mode == "encrypt":
            confirm = self.confirm_edit.text()
            if confirm and confirm != pw:
                self.pw_hint_label.setText("两次输入的口令不一致")
                self.pw_hint_label.setStyleSheet("color: #b91c1c; font-size: 12px;")
                self.pw_hint_label.setVisible(True)
                return

        if len(encoded) > PASSWORD_MAX_UTF8_BYTES:
            self.pw_hint_label.setText(f"口令超出 {PASSWORD_MAX_UTF8_BYTES} 字节上限")
            self.pw_hint_label.setStyleSheet("color: #b91c1c; font-size: 12px;")
            self.pw_hint_label.setVisible(True)
            return

        self.pw_hint_label.clear()
        self.pw_hint_label.setVisible(False)

    def _clear_sensitive_and_status(self) -> None:
        if self.is_task_running:
            return
        self.password_edit.clear()
        self.confirm_edit.clear()
        self.progress_bar.setRange(0, 1000)
        self.progress_bar.setValue(0)
        self.phase_label.setText("就绪")
        self.log_view.clear()

    def _set_controls_busy(self, busy: bool) -> None:
        self.encrypt_radio.setEnabled(not busy)
        self.decrypt_radio.setEnabled(not busy)
        self.input_edit.setEnabled(not busy)
        self.output_edit.setEnabled(not busy)
        self.browse_input_btn.setEnabled(not busy)
        self.browse_output_btn.setEnabled(not busy)
        self.password_edit.setEnabled(not busy)
        self.confirm_edit.setEnabled(not busy)
        self.kdf_combo.setEnabled(not busy)
        self.start_btn.setEnabled(not busy)
        self.clear_btn.setEnabled(not busy)
        self.cancel_btn.setEnabled(busy)

    def _validate_form_before_start(self) -> TaskRequest | None:
        in_str = self.input_edit.text().strip()
        out_str = self.output_edit.text().strip()
        if not in_str or not out_str:
            self._report_validation_error("路径缺失", "请选择输入文件与输出文件路径。")
            return None

        pw = self.password_edit.text()
        try:
            encode_password_utf8(pw)
        except PasswordPolicyError as exc:
            self._report_validation_error("口令无效", str(exc))
            return None

        if self.current_mode == "encrypt" and pw != self.confirm_edit.text():
            self._report_validation_error("口令不一致", "两次输入的口令不一致。")
            return None

        profile_id = int(self.kdf_combo.currentData() or DEFAULT_KDF_PROFILE_ID)
        return TaskRequest(
            operation=self.current_mode,
            input_path=Path(in_str),
            output_path=Path(out_str),
            password=pw,
            kdf_profile_id=profile_id,
        )

    def _report_validation_error(self, title: str, message: str) -> None:
        self.last_outcome = {"status": "validation_rejected", "title": title, "message": message}
        self.phase_label.setText(title)
        self.log_view.setPlainText(f"{title}：{message}")
        if self._show_modal_dialogs:
            QMessageBox.warning(self, title, message)

    def _start_task(self) -> None:
        if self.is_task_running:
            return
        req = self._validate_form_before_start()
        if req is None:
            return

        self.last_outcome = None
        self.log_view.clear()
        self._set_controls_busy(True)
        self.progress_bar.setRange(0, 0)

        controller = CancelController()
        thread = QThread(self)
        worker = FileCryptoWorker(req, controller)
        worker.moveToThread(thread)

        thread.started.connect(worker.run)
        worker.progress_updated.connect(self._on_worker_progress)
        worker.task_succeeded.connect(self._on_worker_succeeded)
        worker.task_failed.connect(self._on_worker_failed)
        worker.finished.connect(thread.quit)
        worker.finished.connect(worker.deleteLater)
        thread.finished.connect(self._on_thread_finished)
        thread.finished.connect(thread.deleteLater)

        self._cancel_controller = controller
        self._worker = worker
        self._thread = thread
        thread.start()

    def _request_cancel(self) -> None:
        if self._cancel_controller is not None:
            accepted = self._cancel_controller.request_cancel()
            self.cancel_btn.setEnabled(False)
            self.phase_label.setText("正在取消..." if accepted else "正在写入结果...")

    def _on_worker_progress(self, phase: str, processed_obj: object, total_obj: object) -> None:
        processed = int(processed_obj)  # type: ignore[arg-type]
        total = int(total_obj) if total_obj is not None else None  # type: ignore[arg-type]

        if phase == "precheck":
            self.progress_bar.setRange(0, 0)
            self.phase_label.setText("准备中...")
        elif phase == "kdf":
            self.progress_bar.setRange(0, 0)
            self.phase_label.setText("密钥派生中...")
        elif phase == "streaming":
            if total and total > 0:
                self.progress_bar.setRange(0, 1000)
                permille = max(0, min(995, int((processed * 1000) // total)))
                self.progress_bar.setValue(permille)
                self.phase_label.setText(f"处理中 {_format_bytes(processed)} / {_format_bytes(total)}")
            else:
                self.progress_bar.setRange(0, 1000)
                self.progress_bar.setValue(500)
                self.phase_label.setText(f"处理中 {_format_bytes(processed)}")
        elif phase == "finalizing":
            self.progress_bar.setRange(0, 1000)
            self.progress_bar.setValue(998)
            self.phase_label.setText("校验并写入输出...")
        elif phase == "completed":
            self.progress_bar.setRange(0, 1000)
            self.progress_bar.setValue(1000)
            self.phase_label.setText("已完成")

    def _on_worker_succeeded(self, result_obj: object) -> None:
        result: FileOperationResult = result_obj  # type: ignore[assignment]
        m = result.metrics
        op_zh = "加密" if result.operation == "encrypt" else "解密"
        self.progress_bar.setRange(0, 1000)
        self.progress_bar.setValue(1000)
        self.phase_label.setText(f"{op_zh}完成")

        if result.operation == "encrypt":
            detail = (
                f"输出：{result.output_path.name}\n"
                f"{_format_bytes(m.plaintext_bytes)} → {_format_bytes(m.ciphertext_bytes)}"
                f"（{m.data_record_count} 块） · 耗时 {m.total_elapsed_ms:.1f} ms"
            )
        else:
            detail = (
                f"输出：{result.output_path.name}\n"
                f"{_format_bytes(m.plaintext_bytes)}（{m.data_record_count} 块完整性校验通过）"
                f" · 耗时 {m.total_elapsed_ms:.1f} ms"
            )
        self.log_view.setPlainText(detail)
        self.last_outcome = {
            "status": "succeeded",
            "operation": result.operation,
            "output_path": str(result.output_path),
            "metrics": m,
        }
        self._update_path_conflict_hint()
        if self._show_modal_dialogs and not self._close_after_worker:
            QMessageBox.information(self, f"{op_zh}完成", detail)

    def _on_worker_failed(self, category: str, title: str, safe_message: str) -> None:
        self.progress_bar.setRange(0, 1000)
        self.progress_bar.setValue(0)
        self.phase_label.setText(title)
        self.log_view.setPlainText(f"{title}：{safe_message}")
        self.last_outcome = {
            "status": "cancelled" if category == "cancelled" else "failed",
            "category": category,
            "title": title,
            "message": safe_message,
        }
        self._update_path_conflict_hint()
        if self._show_modal_dialogs and not self._close_after_worker:
            if category == "cancelled":
                QMessageBox.information(self, title, safe_message)
            else:
                QMessageBox.critical(self, title, safe_message)

    def _on_thread_finished(self) -> None:
        self._thread = None
        self._worker = None
        self._cancel_controller = None
        self._set_controls_busy(False)
        if self._close_after_worker:
            self._close_after_worker = False
            self.close()

    def closeEvent(self, event: QCloseEvent) -> None:
        """Never block main thread or forcefully terminate worker on window close."""
        if self.is_task_running:
            event.ignore()
            self._close_after_worker = True
            if self._cancel_controller is not None:
                self._cancel_controller.request_cancel()
            self.cancel_btn.setEnabled(False)
            self.phase_label.setText("正在取消后台任务并关闭...")
            return
        self.password_edit.clear()
        self.confirm_edit.clear()
        event.accept()
