"""Streaming 4 MiB AES-256-GCM encryption and whole-structure verified decryption."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
import time
from typing import BinaryIO

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .constants import (
    CHUNK_SIZE_V1,
    DEFAULT_KDF_PROFILE_ID,
    END_PAYLOAD_LEN,
    GCM_TAG_LEN,
    HEADER_LEN_V1,
    KEY_LEN,
    MAX_CIPHERTEXT_BYTES,
    MAX_DATA_RECORDS,
    MAX_PLAINTEXT_BYTES,
    MIN_CIPHERTEXT_BYTES,
    RECORD_PREFIX_LEN,
    RECORD_TYPE_DATA,
    RECORD_TYPE_END,
)
from .errors import (
    AuthenticationFailedError,
    FileIoError,
    HeaderFormatError,
    InputStabilityError,
    OperationCancelledError,
    RecordFormatError,
)
from .format_v1 import (
    build_aad,
    build_nonce,
    encode_end_payload,
    encode_header_v1,
    encode_record_prefix_v1,
    parse_header_v1,
    parse_record_prefix_v1,
    verify_end_payload,
)
from .kdf import (
    derive_file_key,
    encode_password_utf8,
    generate_nonce_prefix,
    generate_random_salt,
    validate_kdf_profile,
)

ProgressCallback = Callable[[str, int, int | None], None]
CancelCheck = Callable[[], bool]


@dataclass(frozen=True, slots=True)
class StreamMetrics:
    """Non-sensitive execution metrics for an encryption or decryption stream."""

    kdf_profile_id: int
    plaintext_bytes: int
    ciphertext_bytes: int
    data_record_count: int
    kdf_elapsed_ms: float
    stream_elapsed_ms: float
    total_elapsed_ms: float


def _check_cancel(cancel_check: CancelCheck | None) -> None:
    if cancel_check is not None and cancel_check():
        raise OperationCancelledError("操作已按用户请求安全取消。")


def _notify(
    progress_cb: ProgressCallback | None,
    phase: str,
    processed: int,
    total: int | None,
) -> None:
    if progress_cb is not None:
        progress_cb(phase, processed, total)


def read_exact_or_eof(stream: BinaryIO, target_bytes: int) -> bytes:
    """Read up to target_bytes, looping over short OS reads until full or true EOF."""
    chunks: list[bytes] = []
    remaining = target_bytes
    while remaining > 0:
        try:
            piece = stream.read(remaining)
        except OSError as exc:
            raise FileIoError("读取输入流时发生磁盘或文件系统 I/O 错误。") from exc
        if not piece:
            break
        chunks.append(piece)
        remaining -= len(piece)
    if not chunks:
        return b""
    return chunks[0] if len(chunks) == 1 else b"".join(chunks)


def _write_all(stream: BinaryIO, data: bytes | memoryview) -> int:
    view = memoryview(data)
    total = len(view)
    written = 0
    while written < total:
        try:
            count = stream.write(view[written:])
        except OSError as exc:
            raise FileIoError("写入临时输出流时发生磁盘错误（如磁盘空间不足或权限受限）。") from exc
        if count is None or count <= 0:
            raise FileIoError("写入临时输出流返回异常零字节。")
        written += count
    return total


def _encrypt_stream_core(
    in_stream: BinaryIO,
    out_stream: BinaryIO,
    *,
    password: str,
    kdf_profile_id: int,
    salt: bytes,
    nonce_prefix: bytes,
    expected_plaintext_size: int | None = None,
    progress_cb: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
) -> StreamMetrics:
    t_start = time.perf_counter_ns()
    validate_kdf_profile(kdf_profile_id)
    encode_password_utf8(password)
    if expected_plaintext_size is not None:
        if expected_plaintext_size < 0 or expected_plaintext_size > MAX_PLAINTEXT_BYTES:
            raise RecordFormatError("输入文件大小超出 V1 协议单文件 16 GiB 上限。")

    _check_cancel(cancel_check)
    _notify(progress_cb, "kdf", 0, expected_plaintext_size)

    header = encode_header_v1(
        kdf_profile_id=kdf_profile_id,
        salt=salt,
        nonce_prefix=nonce_prefix,
    )
    t_kdf0 = time.perf_counter_ns()
    key = derive_file_key(password, header.salt, header.kdf_profile_id)
    kdf_elapsed_ms = (time.perf_counter_ns() - t_kdf0) / 1_000_000.0

    _check_cancel(cancel_check)
    if len(key) != KEY_LEN:
        raise HeaderFormatError("派生密钥长度不满足 AES-256 要求。")
    aesgcm = AESGCM(key)

    t_stream0 = time.perf_counter_ns()
    ciphertext_written = _write_all(out_stream, header.raw_bytes)
    plaintext_total = 0
    data_count = 0
    seen_short = False

    while True:
        _check_cancel(cancel_check)
        chunk = read_exact_or_eof(in_stream, CHUNK_SIZE_V1)
        if not chunk:
            break
        if seen_short:
            raise InputStabilityError("输入文件在遇到短末块后继续增长，已拒绝不稳定输入。")
        if data_count >= MAX_DATA_RECORDS:
            raise RecordFormatError("输入文件超过 V1 协议单文件 4096 分块（16 GiB）安全上限。")
        chunk_len = len(chunk)
        if plaintext_total + chunk_len > MAX_PLAINTEXT_BYTES:
            raise RecordFormatError("输入文件累计字节超出 V1 协议 16 GiB 安全上限。")

        prefix = encode_record_prefix_v1(
            record_type=RECORD_TYPE_DATA,
            index=data_count,
            plain_len=chunk_len,
        )
        nonce = build_nonce(header.nonce_prefix, data_count)
        aad = build_aad(header.raw_bytes, prefix.raw_bytes)
        ct_and_tag = aesgcm.encrypt(nonce, chunk, aad)
        if len(ct_and_tag) != chunk_len + GCM_TAG_LEN:
            raise RecordFormatError("AEAD 加密输出长度异常。")

        _check_cancel(cancel_check)
        ciphertext_written += _write_all(out_stream, prefix.raw_bytes)
        ciphertext_written += _write_all(out_stream, ct_and_tag)

        plaintext_total += chunk_len
        data_count += 1
        seen_short = chunk_len < CHUNK_SIZE_V1
        _notify(progress_cb, "streaming", plaintext_total, expected_plaintext_size)

    if expected_plaintext_size is not None and plaintext_total != expected_plaintext_size:
        raise InputStabilityError("输入文件实际读取字节数与初始快照大小不一致。")

    _check_cancel(cancel_check)
    _notify(progress_cb, "finalizing", plaintext_total, expected_plaintext_size)

    end_prefix = encode_record_prefix_v1(
        record_type=RECORD_TYPE_END,
        index=data_count,
        plain_len=END_PAYLOAD_LEN,
    )
    end_payload = encode_end_payload(
        total_plaintext_bytes=plaintext_total,
        data_record_count=data_count,
    )
    end_nonce = build_nonce(header.nonce_prefix, data_count)
    end_aad = build_aad(header.raw_bytes, end_prefix.raw_bytes)
    end_ct_and_tag = aesgcm.encrypt(end_nonce, end_payload, end_aad)

    ciphertext_written += _write_all(out_stream, end_prefix.raw_bytes)
    ciphertext_written += _write_all(out_stream, end_ct_and_tag)

    now_ns = time.perf_counter_ns()
    return StreamMetrics(
        kdf_profile_id=header.kdf_profile_id,
        plaintext_bytes=plaintext_total,
        ciphertext_bytes=ciphertext_written,
        data_record_count=data_count,
        kdf_elapsed_ms=round(kdf_elapsed_ms, 3),
        stream_elapsed_ms=round((now_ns - t_stream0) / 1_000_000.0, 3),
        total_elapsed_ms=round((now_ns - t_start) / 1_000_000.0, 3),
    )


def encrypt_stream_v1(
    in_stream: BinaryIO,
    out_stream: BinaryIO,
    *,
    password: str,
    kdf_profile_id: int = DEFAULT_KDF_PROFILE_ID,
    expected_plaintext_size: int | None = None,
    progress_cb: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
) -> StreamMetrics:
    """Encrypt an input stream into V1 format using fresh OS CSPRNG salt and nonce_prefix."""
    validate_kdf_profile(kdf_profile_id)
    encode_password_utf8(password)
    salt = generate_random_salt()
    nonce_prefix = generate_nonce_prefix()
    return _encrypt_stream_core(
        in_stream,
        out_stream,
        password=password,
        kdf_profile_id=kdf_profile_id,
        salt=salt,
        nonce_prefix=nonce_prefix,
        expected_plaintext_size=expected_plaintext_size,
        progress_cb=progress_cb,
        cancel_check=cancel_check,
    )


def _encrypt_stream_deterministic_for_tests(
    in_stream: BinaryIO,
    out_stream: BinaryIO,
    *,
    password: str,
    kdf_profile_id: int,
    fixed_salt: bytes,
    fixed_nonce_prefix: bytes,
) -> StreamMetrics:
    """Internal test-only entry point for frozen V1 compatibility vectors.

    Never exposed in GUI or public file_service APIs.
    """
    return _encrypt_stream_core(
        in_stream,
        out_stream,
        password=password,
        kdf_profile_id=kdf_profile_id,
        salt=fixed_salt,
        nonce_prefix=fixed_nonce_prefix,
    )


def decrypt_stream_v1(
    in_stream: BinaryIO,
    out_stream: BinaryIO,
    *,
    password: str,
    known_ciphertext_size: int | None = None,
    progress_cb: ProgressCallback | None = None,
    cancel_check: CancelCheck | None = None,
) -> StreamMetrics:
    """Strictly validate and decrypt a V1 stream into a temporary output stream.

    Aborts immediately on first header/record/tag/END/EOF error with 0 retries.
    Caller must NOT publish out_stream unless this function returns normally.
    """
    t_start = time.perf_counter_ns()
    encode_password_utf8(password)

    if known_ciphertext_size is not None:
        if known_ciphertext_size < MIN_CIPHERTEXT_BYTES:
            raise HeaderFormatError(
                f"密文长度不足 V1 最小合法尺寸（至少 {MIN_CIPHERTEXT_BYTES} 字节）。"
            )
        if known_ciphertext_size > MAX_CIPHERTEXT_BYTES:
            raise RecordFormatError("密文长度超出 V1 协议最大合法容量上限。")

    _check_cancel(cancel_check)
    raw_header = read_exact_or_eof(in_stream, HEADER_LEN_V1)
    if len(raw_header) != HEADER_LEN_V1:
        raise HeaderFormatError("文件头不完整（不足 64 字节）。")
    header = parse_header_v1(raw_header)

    _check_cancel(cancel_check)
    _notify(progress_cb, "kdf", 0, known_ciphertext_size)

    t_kdf0 = time.perf_counter_ns()
    key = derive_file_key(password, header.salt, header.kdf_profile_id)
    kdf_elapsed_ms = (time.perf_counter_ns() - t_kdf0) / 1_000_000.0

    _check_cancel(cancel_check)
    aesgcm = AESGCM(key)

    t_stream0 = time.perf_counter_ns()
    ciphertext_read = HEADER_LEN_V1
    expected_index = 0
    plaintext_total = 0
    data_count = 0
    seen_short = False

    while True:
        _check_cancel(cancel_check)
        raw_prefix = read_exact_or_eof(in_stream, RECORD_PREFIX_LEN)
        if len(raw_prefix) == 0:
            raise RecordFormatError("密文在到达认证 END 结束记录前意外截断。")
        if len(raw_prefix) != RECORD_PREFIX_LEN:
            raise RecordFormatError("记录前缀被截断（不足 16 字节）。")
        ciphertext_read += RECORD_PREFIX_LEN

        prefix = parse_record_prefix_v1(raw_prefix, expected_index=expected_index)

        if prefix.record_type == RECORD_TYPE_DATA:
            if seen_short:
                raise RecordFormatError("非末块出现不足 4 MiB 的短 DATA 记录，结构非法。")
            if plaintext_total + prefix.plain_len > MAX_PLAINTEXT_BYTES:
                raise RecordFormatError("累计明文长度超出 V1 协议 16 GiB 上限。")

            body_len = prefix.plain_len + GCM_TAG_LEN
            ct_and_tag = read_exact_or_eof(in_stream, body_len)
            if len(ct_and_tag) != body_len:
                raise RecordFormatError("DATA 记录密文或认证标签被截断。")
            ciphertext_read += body_len

            nonce = build_nonce(header.nonce_prefix, expected_index)
            aad = build_aad(header.raw_bytes, prefix.raw_bytes)
            try:
                plaintext_chunk = aesgcm.decrypt(nonce, ct_and_tag, aad)
            except InvalidTag as exc:
                raise AuthenticationFailedError(
                    "认证验证失败：密码错误，或密文/文件头部/分块结构已被篡改或损坏。"
                ) from None

            _check_cancel(cancel_check)
            _write_all(out_stream, plaintext_chunk)

            plaintext_total += len(plaintext_chunk)
            data_count += 1
            expected_index += 1
            seen_short = prefix.plain_len < CHUNK_SIZE_V1
            _notify(progress_cb, "streaming", ciphertext_read, known_ciphertext_size)
            continue

        # END record
        end_body_len = END_PAYLOAD_LEN + GCM_TAG_LEN
        end_ct_and_tag = read_exact_or_eof(in_stream, end_body_len)
        if len(end_ct_and_tag) != end_body_len:
            raise RecordFormatError("END 结束记录密文或认证标签被截断。")
        ciphertext_read += end_body_len

        end_nonce = build_nonce(header.nonce_prefix, expected_index)
        end_aad = build_aad(header.raw_bytes, prefix.raw_bytes)
        try:
            end_payload = aesgcm.decrypt(end_nonce, end_ct_and_tag, end_aad)
        except InvalidTag:
            raise AuthenticationFailedError(
                "认证验证失败：密码错误，或文件结尾/结构已被篡改或截断。"
            ) from None

        verify_end_payload(
            end_payload,
            expected_total_bytes=plaintext_total,
            expected_data_count=data_count,
        )

        # Strict real EOF check: zero trailing bytes permitted after END.
        trailing = read_exact_or_eof(in_stream, 1)
        if trailing:
            raise RecordFormatError("END 结束记录后存在非法尾随字节或附加数据。")
        if known_ciphertext_size is not None and ciphertext_read != known_ciphertext_size:
            raise InputStabilityError("密文实际读取长度与初始文件大小不一致。")

        _notify(progress_cb, "finalizing", ciphertext_read, known_ciphertext_size)
        break

    now_ns = time.perf_counter_ns()
    return StreamMetrics(
        kdf_profile_id=header.kdf_profile_id,
        plaintext_bytes=plaintext_total,
        ciphertext_bytes=ciphertext_read,
        data_record_count=data_count,
        kdf_elapsed_ms=round(kdf_elapsed_ms, 3),
        stream_elapsed_ms=round((now_ns - t_stream0) / 1_000_000.0, 3),
        total_elapsed_ms=round((now_ns - t_start) / 1_000_000.0, 3),
    )
