"""Tests for Windows safe file publication, lock detection, cancel, and fault cleanup."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
from pathlib import Path
import pytest

from aesgcm_security import (
    AuthenticationFailedError,
    CancelController,
    FileIoError,
    InputStabilityError,
    OperationCancelledError,
    OutputExistsError,
    PathConflictError,
    decrypt_file,
    encrypt_file,
)
from aesgcm_security.constants import CHUNK_SIZE_V1
import aesgcm_security.crypto_engine as ce


def _assert_no_temp_residuals(directory: Path) -> None:
    residuals = list(directory.glob(".aesgcm-tmp-*.part"))
    assert residuals == [], f"Unexpected residual temp files: {residuals}"


def test_file_service_roundtrip_unicode_paths(tmp_path: Path) -> None:
    sub = tmp_path / "中文目录 空格_测试"
    sub.mkdir()
    src = sub / "源明文_报告.bin"
    enc = sub / "源明文_报告.bin.agcm"
    dec = sub / "恢复明文_报告.bin"

    payload = b"Windows Unicode Path & Atomic Publish Verification!\n" * 500
    src.write_bytes(payload)

    enc_res = encrypt_file(src, enc, "口令-2026-Strong!", kdf_profile_id=1)
    assert enc.is_file()
    assert enc_res.metrics.plaintext_bytes == len(payload)
    _assert_no_temp_residuals(sub)

    dec_res = decrypt_file(enc, dec, "口令-2026-Strong!")
    assert dec.is_file()
    assert dec.read_bytes() == payload
    assert dec_res.metrics.plaintext_bytes == len(payload)
    _assert_no_temp_residuals(sub)


def test_refuses_overwriting_existing_output_and_preserves_both(tmp_path: Path) -> None:
    src = tmp_path / "input.txt"
    existing_out = tmp_path / "output.agcm"
    src.write_bytes(b"original-input")
    existing_out.write_bytes(b"pre-existing-valuable-file")

    with pytest.raises(OutputExistsError):
        encrypt_file(src, existing_out, "password123")

    assert src.read_bytes() == b"original-input"
    assert existing_out.read_bytes() == b"pre-existing-valuable-file"
    _assert_no_temp_residuals(tmp_path)


def test_refuses_same_input_and_output_case_insensitive(tmp_path: Path) -> None:
    src = tmp_path / "DataFile.bin"
    src.write_bytes(b"important-data")
    upper_alias = tmp_path / "datafile.BIN"

    with pytest.raises(PathConflictError):
        encrypt_file(src, upper_alias, "password123")
    assert src.read_bytes() == b"important-data"


def test_tampered_last_chunk_never_publishes_partial_plaintext(tmp_path: Path) -> None:
    # 2 chunks (4 MiB + 512 B): chunk 0 succeeds and writes to temp file, chunk 1 fails tag!
    src = tmp_path / "two_chunks.bin"
    enc = tmp_path / "two_chunks.bin.agcm"
    dec = tmp_path / "recovered.bin"
    original = b"A" * CHUNK_SIZE_V1 + b"B" * 512
    src.write_bytes(original)

    encrypt_file(src, enc, "secret-pass", kdf_profile_id=1)
    tampered = bytearray(enc.read_bytes())
    tampered[-60] ^= 0xFF  # Corrupt inside chunk 1 / END near end of file
    enc.write_bytes(bytes(tampered))

    with pytest.raises(AuthenticationFailedError):
        decrypt_file(enc, dec, "secret-pass")

    assert not dec.exists(), "Partial plaintext MUST NEVER be published!"
    _assert_no_temp_residuals(tmp_path)


def test_cooperative_cancel_cleans_temp_and_keeps_input(tmp_path: Path) -> None:
    src = tmp_path / "large.bin"
    enc = tmp_path / "large.bin.agcm"
    src.write_bytes(b"X" * (2 * CHUNK_SIZE_V1 + 1024))

    controller = CancelController()

    def on_progress(phase: str, processed: int, total: int | None) -> None:
        if phase == "streaming" and processed >= CHUNK_SIZE_V1:
            controller.request_cancel()

    with pytest.raises(OperationCancelledError):
        encrypt_file(
            src,
            enc,
            "cancel-test-pass",
            kdf_profile_id=1,
            cancel_controller=controller,
            progress_cb=on_progress,
        )

    assert not enc.exists()
    assert src.stat().st_size == 2 * CHUNK_SIZE_V1 + 1024
    _assert_no_temp_residuals(tmp_path)


def test_late_cancel_after_commit_preserves_finished_output(tmp_path: Path) -> None:
    src = tmp_path / "small.bin"
    enc = tmp_path / "small.bin.agcm"
    src.write_bytes(b"committed-content")
    controller = CancelController()

    def on_progress(phase: str, processed: int, total: int | None) -> None:
        if phase == "completed":
            accepted = controller.request_cancel()
            assert accepted is False

    encrypt_file(
        src,
        enc,
        "commit-test-pass",
        kdf_profile_id=1,
        cancel_controller=controller,
        progress_cb=on_progress,
    )
    assert enc.is_file()
    _assert_no_temp_residuals(tmp_path)


def test_simulated_disk_full_mid_write_cleans_temp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    src = tmp_path / "source.bin"
    enc = tmp_path / "out.agcm"
    src.write_bytes(b"D" * (CHUNK_SIZE_V1 + 100))

    calls = 0
    real_write_all = ce._write_all

    def failing_write_all(stream, data):  # type: ignore[no-untyped-def]
        nonlocal calls
        calls += 1
        if calls >= 3:
            raise OSError(28, "No space left on device (simulated ENOSPC)")
        return real_write_all(stream, data)

    monkeypatch.setattr(ce, "_write_all", failing_write_all)
    with pytest.raises(FileIoError):
        encrypt_file(src, enc, "disk-full-pass", kdf_profile_id=1)

    assert not enc.exists()
    assert src.stat().st_size == CHUNK_SIZE_V1 + 100
    _assert_no_temp_residuals(tmp_path)


def test_windows_write_locked_input_rejected_cleanly(tmp_path: Path) -> None:
    locked = tmp_path / "write_locked.bin"
    locked.write_bytes(b"currently-being-written")
    out = tmp_path / "locked.agcm"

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
    GENERIC_WRITE = 0x40000000
    FILE_SHARE_READ = 0x00000001
    OPEN_EXISTING = 3
    handle = kernel32.CreateFileW(
        str(locked), GENERIC_WRITE, FILE_SHARE_READ, None, OPEN_EXISTING, 0x80, None
    )
    assert handle and ctypes.c_void_p(handle).value != ctypes.c_void_p(-1).value
    try:
        # Even though writer allows FILE_SHARE_READ, our reader does NOT grant
        # FILE_SHARE_WRITE, so CreateFileW rejects concurrent writer with WinError 32!
        with pytest.raises(InputStabilityError):
            encrypt_file(locked, out, "lock-pass", kdf_profile_id=1)
    finally:
        kernel32.CloseHandle(handle)
    assert not out.exists()
    _assert_no_temp_residuals(tmp_path)
