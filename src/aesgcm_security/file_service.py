"""Windows safe file service: stable read handles, temp output, cancel/commit gate."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from dataclasses import dataclass
import msvcrt
import os
from pathlib import Path
import secrets
import stat
import threading
from typing import BinaryIO

from .constants import DEFAULT_KDF_PROFILE_ID
from .crypto_engine import ProgressCallback, StreamMetrics, decrypt_stream_v1, encrypt_stream_v1
from .errors import (
    AesGcmSecurityError,
    CleanupFailedError,
    FileIoError,
    InputStabilityError,
    OperationCancelledError,
    OutputExistsError,
    PathConflictError,
)
from .kdf import encode_password_utf8, validate_kdf_profile

_GENERIC_READ = 0x80000000
_FILE_SHARE_READ = 0x00000001
_OPEN_EXISTING = 3
_FILE_ATTRIBUTE_NORMAL = 0x00000080
_FILE_FLAG_SEQUENTIAL_SCAN = 0x08000000
_INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value
_ERROR_FILE_NOT_FOUND = 2
_ERROR_PATH_NOT_FOUND = 3
_ERROR_ACCESS_DENIED = 5
_ERROR_SHARING_VIOLATION = 32
_ERROR_LOCK_VIOLATION = 33


class _FILETIME(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]


class _BY_HANDLE_FILE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", _FILETIME),
        ("ftLastAccessTime", _FILETIME),
        ("ftLastWriteTime", _FILETIME),
        ("dwVolumeSerialNumber", wintypes.DWORD),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("nNumberOfLinks", wintypes.DWORD),
        ("nFileIndexHigh", wintypes.DWORD),
        ("nFileIndexLow", wintypes.DWORD),
    ]


@dataclass(frozen=True, slots=True)
class _FileIdentity:
    volume_serial: int
    file_index: int
    size_bytes: int
    last_write_time: int


class CancelController:
    """Thread-safe cooperative cancellation and serialized commit decision point."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancel_requested = False
        self._committed_or_committing = False

    def request_cancel(self) -> bool:
        """Request cancellation. Returns False if final commit has already started."""
        with self._lock:
            if self._committed_or_committing:
                return False
            self._cancel_requested = True
            return True

    def is_cancelled(self) -> bool:
        with self._lock:
            return self._cancel_requested and not self._committed_or_committing

    def enter_commit_or_raise(self) -> None:
        """Serialize the final cancel-vs-commit boundary per ."""
        with self._lock:
            if self._cancel_requested:
                raise OperationCancelledError("操作在最终发布前已按用户请求取消。")
            self._committed_or_committing = True


@dataclass(frozen=True, slots=True)
class FileOperationResult:
    """Completed and published file encryption or decryption summary."""

    operation: str
    input_path: Path
    output_path: Path
    metrics: StreamMetrics


def _get_win32_handle_identity(raw_handle: int) -> _FileIdentity:
    info = _BY_HANDLE_FILE_INFORMATION()
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_BY_HANDLE_FILE_INFORMATION),
    ]
    kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    if not kernel32.GetFileInformationByHandle(wintypes.HANDLE(raw_handle), ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    if info.dwFileAttributes & stat.FILE_ATTRIBUTE_DIRECTORY:
        raise PathConflictError("所选输入路径是目录而非普通文件。")
    size_bytes = (int(info.nFileSizeHigh) << 32) | int(info.nFileSizeLow)
    file_index = (int(info.nFileIndexHigh) << 32) | int(info.nFileIndexLow)
    mtime = (int(info.ftLastWriteTime.dwHighDateTime) << 32) | int(
        info.ftLastWriteTime.dwLowDateTime
    )
    return _FileIdentity(
        volume_serial=int(info.dwVolumeSerialNumber),
        file_index=file_index,
        size_bytes=size_bytes,
        last_write_time=mtime,
    )


def _open_stable_windows_reader(path: Path) -> tuple[BinaryIO, _FileIdentity]:
    """Open input file on Windows allowing concurrent readers only (no write/delete share)."""
    if os.name != "nt":
        stream = path.open("rb")
        st = os.fstat(stream.fileno())
        ident = _FileIdentity(st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
        return stream, ident

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    kernel32.CreateFileW.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    handle = kernel32.CreateFileW(
        str(path),
        _GENERIC_READ,
        _FILE_SHARE_READ,
        None,
        _OPEN_EXISTING,
        _FILE_ATTRIBUTE_NORMAL | _FILE_FLAG_SEQUENTIAL_SCAN,
        None,
    )
    if handle is None or ctypes.c_void_p(handle).value == _INVALID_HANDLE_VALUE:
        err = ctypes.get_last_error()
        if err in (_ERROR_FILE_NOT_FOUND, _ERROR_PATH_NOT_FOUND):
            raise PathConflictError("输入文件不存在或路径无效。")
        if err in (_ERROR_SHARING_VIOLATION, _ERROR_LOCK_VIOLATION):
            raise InputStabilityError("输入文件正被其他程序写入或独占锁定，已拒绝读取。")
        if err == _ERROR_ACCESS_DENIED:
            if path.exists() and path.is_dir():
                raise PathConflictError("输入路径是目录而非文件。")
            raise FileIoError("无权限读取所选输入文件。")
        raise FileIoError(f"无法打开输入文件（Windows 错误码 {err}）。")

    try:
        identity = _get_win32_handle_identity(handle)
        fd = msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY)
    except Exception:
        kernel32.CloseHandle(handle)
        raise

    try:
        stream = os.fdopen(fd, "rb")
    except Exception:
        os.close(fd)
        raise
    return stream, identity


def _verify_reader_unchanged(stream: BinaryIO, initial: _FileIdentity) -> None:
    if os.name == "nt":
        raw_handle = msvcrt.get_osfhandle(stream.fileno())
        current = _get_win32_handle_identity(raw_handle)
    else:
        st = os.fstat(stream.fileno())
        current = _FileIdentity(st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns)
    if (
        current.volume_serial != initial.volume_serial
        or current.file_index != initial.file_index
        or current.size_bytes != initial.size_bytes
        or current.last_write_time != initial.last_write_time
    ):
        raise InputStabilityError("输入文件在处理期间大小、身份或修改时间发生变化。")


def _prepare_paths(input_path: str | Path, output_path: str | Path) -> tuple[Path, Path]:
    if not str(input_path).strip() or not str(output_path).strip():
        raise PathConflictError("输入路径与输出路径均不能为空。")
    in_p = Path(os.path.abspath(os.fspath(input_path)))
    out_p = Path(os.path.abspath(os.fspath(output_path)))

    if os.path.normcase(str(in_p)) == os.path.normcase(str(out_p)):
        raise PathConflictError("输出路径不能与输入路径相同（禁止覆盖原始输入文件）。")

    if not in_p.exists():
        raise PathConflictError("输入文件不存在。")
    if in_p.is_dir():
        raise PathConflictError("输入路径不能是目录。")

    parent = out_p.parent
    if not parent.exists() or not parent.is_dir():
        raise PathConflictError("输出文件的父目录不存在或不是有效目录。")

    # Pre-check target existence (including broken symlink) before running expensive KDF.
    if os.path.lexists(out_p):
        try:
            if os.path.samefile(in_p, out_p):
                raise PathConflictError("输出路径与输入文件指向同一底层文件对象，禁止覆盖输入。")
        except OSError:
            pass
        raise OutputExistsError("目标输出文件已存在；系统默认拒绝覆盖已有文件。")

    # Also ensure resolved target path cannot collide with resolved input path via parent junction/link.
    try:
        resolved_in = in_p.resolve(strict=True)
        resolved_out_parent = parent.resolve(strict=True)
        resolved_out = resolved_out_parent / out_p.name
        if os.path.normcase(str(resolved_in)) == os.path.normcase(str(resolved_out)):
            raise PathConflictError("输出路径经目录链接解析后指向输入文件自身，已拒绝操作。")
    except AesGcmSecurityError:
        raise
    except OSError as exc:
        raise PathConflictError("无法解析输入或输出目录路径。") from exc

    return in_p, out_p


def _create_exclusive_temp_file(target_dir: Path) -> tuple[Path, BinaryIO]:
    for _ in range(8):
        token = secrets.token_hex(12)
        candidate = target_dir / f".aesgcm-tmp-{token}.part"
        try:
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
            fd = os.open(str(candidate), flags, 0o600)
            return candidate, os.fdopen(fd, "wb")
        except FileExistsError:
            continue
        except PermissionError as exc:
            raise FileIoError("无权限在目标输出目录创建受控临时文件。") from exc
        except OSError as exc:
            raise FileIoError("无法在目标输出目录创建临时文件。") from exc
    raise FileIoError("无法在目标目录分配唯一临时文件名。")


def _execute_file_operation(
    *,
    operation: str,
    input_path: str | Path,
    output_path: str | Path,
    password: str,
    kdf_profile_id: int = DEFAULT_KDF_PROFILE_ID,
    cancel_controller: CancelController | None = None,
    progress_cb: ProgressCallback | None = None,
) -> FileOperationResult:
    encode_password_utf8(password)
    if operation == "encrypt":
        validate_kdf_profile(kdf_profile_id)

    controller = cancel_controller or CancelController()
    if controller.is_cancelled():
        raise OperationCancelledError("操作在启动前已取消。")

    in_p, out_p = _prepare_paths(input_path, output_path)
    in_stream: BinaryIO | None = None
    temp_stream: BinaryIO | None = None
    temp_path: Path | None = None
    committed = False
    primary_error: AesGcmSecurityError | None = None

    try:
        in_stream, initial_identity = _open_stable_windows_reader(in_p)
        temp_path, temp_stream = _create_exclusive_temp_file(out_p.parent)

        # Double-check open handle identities never alias on Windows.
        if os.name == "nt":
            temp_ident = _get_win32_handle_identity(msvcrt.get_osfhandle(temp_stream.fileno()))
            if (
                temp_ident.volume_serial == initial_identity.volume_serial
                and temp_ident.file_index == initial_identity.file_index
            ):
                raise PathConflictError("临时输出句柄与输入文件身份冲突。")

        if operation == "encrypt":
            metrics = encrypt_stream_v1(
                in_stream,
                temp_stream,
                password=password,
                kdf_profile_id=kdf_profile_id,
                expected_plaintext_size=initial_identity.size_bytes,
                progress_cb=progress_cb,
                cancel_check=controller.is_cancelled,
            )
        else:
            metrics = decrypt_stream_v1(
                in_stream,
                temp_stream,
                password=password,
                known_ciphertext_size=initial_identity.size_bytes,
                progress_cb=progress_cb,
                cancel_check=controller.is_cancelled,
            )

        _verify_reader_unchanged(in_stream, initial_identity)

        try:
            temp_stream.flush()
            os.fsync(temp_stream.fileno())
            temp_stream.close()
            temp_stream = None
        except OSError as exc:
            raise FileIoError("刷新或关闭临时输出文件时发生磁盘 I/O 错误。") from exc

        in_stream.close()
        in_stream = None

        # Serialized decision boundary: cancel before here aborts & cleans temp;
        # once inside commit, actual rename outcome governs final state.
        controller.enter_commit_or_raise()

        if os.path.lexists(out_p):
            raise OutputExistsError("目标输出路径在校验期间出现同名文件，已拒绝覆盖发布。")
        try:
            os.rename(temp_path, out_p)
        except FileExistsError as exc:
            raise OutputExistsError("目标输出文件已存在，原子发布拒绝覆盖。") from exc
        except PermissionError as exc:
            raise FileIoError("发布最终输出文件时权限不足或目标被占用。") from exc
        except OSError as exc:
            raise FileIoError("将已验证临时文件发布为正式输出时失败。") from exc

        committed = True
        if progress_cb is not None:
            done_bytes = (
                metrics.plaintext_bytes if operation == "encrypt" else metrics.ciphertext_bytes
            )
            progress_cb("completed", done_bytes, done_bytes)

        return FileOperationResult(
            operation=operation,
            input_path=in_p,
            output_path=out_p,
            metrics=metrics,
        )
    except AesGcmSecurityError as exc:
        primary_error = exc
        raise
    except OSError as exc:
        primary_error = FileIoError("文件处理过程中发生未预期的操作系统 I/O 异常。")
        raise primary_error from exc
    finally:
        if temp_stream is not None:
            try:
                temp_stream.close()
            except OSError:
                pass
        if in_stream is not None:
            try:
                in_stream.close()
            except OSError:
                pass
        if not committed and temp_path is not None and os.path.lexists(temp_path):
            try:
                os.unlink(temp_path)
            except OSError as cleanup_exc:
                cause_cat = primary_error.category if primary_error is not None else "unknown"
                raise CleanupFailedError(
                    f"操作未完成且未能自动清理临时输出文件：{temp_path}",
                    residual_path=str(temp_path),
                    cause_category=cause_cat,
                ) from cleanup_exc


def encrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    password: str,
    *,
    kdf_profile_id: int = DEFAULT_KDF_PROFILE_ID,
    cancel_controller: CancelController | None = None,
    progress_cb: ProgressCallback | None = None,
) -> FileOperationResult:
    """Encrypt input_path to a new V1 .agcm file at output_path without overwriting."""
    return _execute_file_operation(
        operation="encrypt",
        input_path=input_path,
        output_path=output_path,
        password=password,
        kdf_profile_id=kdf_profile_id,
        cancel_controller=cancel_controller,
        progress_cb=progress_cb,
    )


def decrypt_file(
    input_path: str | Path,
    output_path: str | Path,
    password: str,
    *,
    cancel_controller: CancelController | None = None,
    progress_cb: ProgressCallback | None = None,
) -> FileOperationResult:
    """Verify full V1 structure of input_path and atomically publish plaintext to output_path."""
    return _execute_file_operation(
        operation="decrypt",
        input_path=input_path,
        output_path=output_path,
        password=password,
        cancel_controller=cancel_controller,
        progress_cb=progress_cb,
    )
