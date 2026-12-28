"""Dedicated QThread worker object with throttled, non-sensitive progress signals."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import time

from PySide6.QtCore import QObject, Signal, Slot

from ..constants import DEFAULT_KDF_PROFILE_ID
from ..file_service import CancelController, FileOperationResult, decrypt_file, encrypt_file
from .error_mapping import describe_error_for_user


@dataclass(frozen=True, slots=True)
class TaskRequest:
    """One-shot task parameters passed to a single-use background worker."""

    operation: str  # "encrypt" or "decrypt"
    input_path: Path
    output_path: Path
    password: str
    kdf_profile_id: int = DEFAULT_KDF_PROFILE_ID


class FileCryptoWorker(QObject):
    """Background worker executing one file encryption or decryption task."""

    progress_updated = Signal(str, object, object)  # (phase, processed_int, total_or_none)
    task_succeeded = Signal(object)  # FileOperationResult
    task_failed = Signal(str, str, str)  # (category, title, safe_message)
    finished = Signal()

    def __init__(
        self,
        request: TaskRequest,
        cancel_controller: CancelController,
        *,
        throttle_interval_s: float = 0.04,
    ) -> None:
        super().__init__()
        self._request: TaskRequest | None = request
        self._cancel_controller = cancel_controller
        self._throttle_interval_s = throttle_interval_s
        self._last_emit_time = 0.0
        self._last_phase = ""

    def _on_progress(self, phase: str, processed: int, total: int | None) -> None:
        now = time.monotonic()
        if (
            phase != self._last_phase
            or phase in ("kdf", "finalizing", "completed")
            or (now - self._last_emit_time) >= self._throttle_interval_s
        ):
            self._last_phase = phase
            self._last_emit_time = now
            self.progress_updated.emit(phase, processed, total)

    @Slot()
    def run(self) -> None:
        req = self._request
        # Release reference containing password string immediately onto local stack frame
        self._request = None
        if req is None:
            self.finished.emit()
            return

        try:
            self.progress_updated.emit("precheck", 0, None)
            if req.operation == "encrypt":
                result: FileOperationResult = encrypt_file(
                    req.input_path,
                    req.output_path,
                    req.password,
                    kdf_profile_id=req.kdf_profile_id,
                    cancel_controller=self._cancel_controller,
                    progress_cb=self._on_progress,
                )
            else:
                result = decrypt_file(
                    req.input_path,
                    req.output_path,
                    req.password,
                    cancel_controller=self._cancel_controller,
                    progress_cb=self._on_progress,
                )
            self.task_succeeded.emit(result)
        except BaseException as exc:  # noqa: BLE001
            category = getattr(exc, "category", "unexpected_error")
            title, message = describe_error_for_user(exc)
            self.task_failed.emit(category, title, message)
        finally:
            req = None
            self.finished.emit()
