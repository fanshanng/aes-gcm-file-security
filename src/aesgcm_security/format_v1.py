"""Fixed-width V1 binary header, record prefix, Nonce, AAD, and END codec."""

from __future__ import annotations

from dataclasses import dataclass
import struct

from .constants import (
    AAD_DOMAIN,
    AAD_LEN,
    CHUNK_SIZE_V1,
    END_PAYLOAD_LEN,
    FORMAT_VERSION_V1,
    HEADER_FLAGS_V1,
    HEADER_LEN_V1,
    MAGIC,
    MAX_DATA_RECORDS,
    MAX_PLAINTEXT_BYTES,
    NONCE_LEN,
    NONCE_PREFIX_LEN,
    RECORD_PREFIX_LEN,
    RECORD_TYPE_DATA,
    RECORD_TYPE_END,
    SALT_LEN,
    SUITE_ID_V1,
)
from .errors import HeaderFormatError, RecordFormatError, UnsupportedVersionError
from .kdf import KdfProfile, validate_kdf_profile

_HEADER_STRUCT = struct.Struct(">8sHHHHII32s8s")
_PREFIX_STRUCT = struct.Struct(">BBHIII")
_END_PAYLOAD_STRUCT = struct.Struct(">QQ")
_U32_BE = struct.Struct(">I")

assert _HEADER_STRUCT.size == HEADER_LEN_V1
assert _PREFIX_STRUCT.size == RECORD_PREFIX_LEN
assert _END_PAYLOAD_STRUCT.size == END_PAYLOAD_LEN


@dataclass(frozen=True, slots=True)
class FileHeaderV1:
    """Validated 64-byte V1 file header retaining raw bytes for AAD binding."""

    version: int
    header_len: int
    suite_id: int
    kdf_profile_id: int
    kdf_profile: KdfProfile
    chunk_size: int
    flags: int
    salt: bytes
    nonce_prefix: bytes
    raw_bytes: bytes


@dataclass(frozen=True, slots=True)
class RecordPrefixV1:
    """Validated 16-byte V1 record prefix retaining raw bytes for AAD binding."""

    record_type: int
    record_flags: int
    reserved16: int
    index: int
    plain_len: int
    reserved32: int
    raw_bytes: bytes


def encode_header_v1(*, kdf_profile_id: int, salt: bytes, nonce_prefix: bytes) -> FileHeaderV1:
    """Serialize and validate a 64-byte V1 file header."""
    profile = validate_kdf_profile(kdf_profile_id)
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_LEN:
        raise HeaderFormatError("文件头 Salt 必须为 32 字节。")
    if not isinstance(nonce_prefix, (bytes, bytearray)) or len(nonce_prefix) != NONCE_PREFIX_LEN:
        raise HeaderFormatError("文件头 Nonce 前缀必须为 8 字节。")
    salt_b = bytes(salt)
    prefix_b = bytes(nonce_prefix)
    raw = _HEADER_STRUCT.pack(
        MAGIC,
        FORMAT_VERSION_V1,
        HEADER_LEN_V1,
        SUITE_ID_V1,
        profile.profile_id,
        CHUNK_SIZE_V1,
        HEADER_FLAGS_V1,
        salt_b,
        prefix_b,
    )
    return FileHeaderV1(
        version=FORMAT_VERSION_V1,
        header_len=HEADER_LEN_V1,
        suite_id=SUITE_ID_V1,
        kdf_profile_id=profile.profile_id,
        kdf_profile=profile,
        chunk_size=CHUNK_SIZE_V1,
        flags=HEADER_FLAGS_V1,
        salt=salt_b,
        nonce_prefix=prefix_b,
        raw_bytes=raw,
    )


def parse_header_v1(raw_header: bytes) -> FileHeaderV1:
    """Strictly parse and validate a 64-byte V1 header prior to KDF execution."""
    if not isinstance(raw_header, (bytes, bytearray)) or len(raw_header) != HEADER_LEN_V1:
        raise HeaderFormatError("文件头长度不足或不是有效的 64 字节定宽头。")
    raw = bytes(raw_header)
    (
        magic,
        version,
        header_len,
        suite_id,
        kdf_profile_id,
        chunk_size,
        flags,
        salt,
        nonce_prefix,
    ) = _HEADER_STRUCT.unpack(raw)

    if magic != MAGIC:
        raise HeaderFormatError("文件魔数不匹配，不是有效的 AGCMFILE 加密文件。")
    if version != FORMAT_VERSION_V1:
        raise UnsupportedVersionError(f"不支持的文件格式版本 ({version})，仅支持 V1。")
    if header_len != HEADER_LEN_V1:
        raise HeaderFormatError(f"文件头声明长度非法 ({header_len})，必须为 {HEADER_LEN_V1}。")
    if suite_id != SUITE_ID_V1:
        raise UnsupportedVersionError(f"不支持的密码算法套件标识 ({suite_id})。")
    if flags != HEADER_FLAGS_V1:
        raise HeaderFormatError("文件头保留标志位必须全为 0。")
    if chunk_size != CHUNK_SIZE_V1:
        raise HeaderFormatError(f"文件头分块大小非法 ({chunk_size})，固定要求 4 MiB。")

    profile = validate_kdf_profile(kdf_profile_id)
    return FileHeaderV1(
        version=version,
        header_len=header_len,
        suite_id=suite_id,
        kdf_profile_id=kdf_profile_id,
        kdf_profile=profile,
        chunk_size=chunk_size,
        flags=flags,
        salt=salt,
        nonce_prefix=nonce_prefix,
        raw_bytes=raw,
    )


def encode_record_prefix_v1(*, record_type: int, index: int, plain_len: int) -> RecordPrefixV1:
    """Serialize a 16-byte record prefix with strict bounds checks."""
    if record_type not in (RECORD_TYPE_DATA, RECORD_TYPE_END):
        raise RecordFormatError("记录类型标识非法。")
    if isinstance(index, bool) or not isinstance(index, int) or not (0 <= index <= MAX_DATA_RECORDS):
        raise RecordFormatError("记录序号超出 V1 允许范围。")
    if record_type == RECORD_TYPE_DATA:
        if not (1 <= plain_len <= CHUNK_SIZE_V1):
            raise RecordFormatError("DATA 记录明文长度必须在 1..4194304 字节之间。")
        if index >= MAX_DATA_RECORDS:
            raise RecordFormatError("DATA 记录数量超出单文件 4096 块上限。")
    else:
        if plain_len != END_PAYLOAD_LEN:
            raise RecordFormatError("END 记录负载长度必须固定为 16 字节。")

    raw = _PREFIX_STRUCT.pack(record_type, 0, 0, index, plain_len, 0)
    return RecordPrefixV1(
        record_type=record_type,
        record_flags=0,
        reserved16=0,
        index=index,
        plain_len=plain_len,
        reserved32=0,
        raw_bytes=raw,
    )


def parse_record_prefix_v1(raw_prefix: bytes, *, expected_index: int) -> RecordPrefixV1:
    """Strictly parse a 16-byte record prefix and enforce local contiguous index."""
    if not isinstance(raw_prefix, (bytes, bytearray)) or len(raw_prefix) != RECORD_PREFIX_LEN:
        raise RecordFormatError("记录前缀被截断或长度不足 16 字节。")
    raw = bytes(raw_prefix)
    record_type, record_flags, reserved16, index, plain_len, reserved32 = _PREFIX_STRUCT.unpack(raw)

    if record_type not in (RECORD_TYPE_DATA, RECORD_TYPE_END):
        raise RecordFormatError(f"未知或非法的记录类型 ({record_type})。")
    if record_flags != 0 or reserved16 != 0 or reserved32 != 0:
        raise RecordFormatError("记录前缀保留字段或标志位必须全为 0。")
    if index != expected_index or not (0 <= index <= MAX_DATA_RECORDS):
        raise RecordFormatError("记录序号不连续或超出上限（检测到删块、重排、重复或异常跳转）。")

    if record_type == RECORD_TYPE_DATA:
        if index >= MAX_DATA_RECORDS:
            raise RecordFormatError("DATA 记录数量超出 V1 单文件 4096 块上限。")
        if not (1 <= plain_len <= CHUNK_SIZE_V1):
            raise RecordFormatError("DATA 记录声明长度非法（禁止零长块或超 4 MiB 分块）。")
    else:
        if plain_len != END_PAYLOAD_LEN:
            raise RecordFormatError("END 记录声明长度必须固定为 16 字节。")

    return RecordPrefixV1(
        record_type=record_type,
        record_flags=record_flags,
        reserved16=reserved16,
        index=index,
        plain_len=plain_len,
        reserved32=reserved32,
        raw_bytes=raw,
    )


def build_nonce(nonce_prefix: bytes, expected_index: int) -> bytes:
    """Construct 12-byte Nonce = nonce_prefix[8] || U32_BE(expected_index)."""
    if not isinstance(nonce_prefix, (bytes, bytearray)) or len(nonce_prefix) != NONCE_PREFIX_LEN:
        raise RecordFormatError("Nonce 前缀长度非法。")
    if isinstance(expected_index, bool) or not (0 <= expected_index <= MAX_DATA_RECORDS):
        raise RecordFormatError("Nonce 计数器超出单文件安全预算上限。")
    return bytes(nonce_prefix) + _U32_BE.pack(expected_index)


def build_aad(raw_header: bytes, raw_prefix: bytes) -> bytes:
    """Construct 88-byte AAD = ASCII('AGCM-AAD')[8] || raw_header[64] || raw_prefix[16]."""
    if len(raw_header) != HEADER_LEN_V1 or len(raw_prefix) != RECORD_PREFIX_LEN:
        raise RecordFormatError("AAD 输入的原始头部或记录前缀长度非法。")
    aad = AAD_DOMAIN + bytes(raw_header) + bytes(raw_prefix)
    assert len(aad) == AAD_LEN
    return aad


def encode_end_payload(*, total_plaintext_bytes: int, data_record_count: int) -> bytes:
    """Pack 16-byte END payload (total_plaintext_bytes, data_record_count)."""
    expected_chunks = (total_plaintext_bytes + CHUNK_SIZE_V1 - 1) // CHUNK_SIZE_V1
    if (
        not (0 <= total_plaintext_bytes <= MAX_PLAINTEXT_BYTES)
        or not (0 <= data_record_count <= MAX_DATA_RECORDS)
        or data_record_count != expected_chunks
    ):
        raise RecordFormatError("END 汇总计数或总长度不符合 V1 分块约束。")
    return _END_PAYLOAD_STRUCT.pack(total_plaintext_bytes, data_record_count)


def verify_end_payload(
    raw_payload: bytes, *, expected_total_bytes: int, expected_data_count: int
) -> tuple[int, int]:
    """Unpack and verify authenticated 16-byte END payload against local accumulators."""
    if len(raw_payload) != END_PAYLOAD_LEN:
        raise RecordFormatError("认证后的 END 明文负载长度异常。")
    end_total, end_count = _END_PAYLOAD_STRUCT.unpack(raw_payload)
    expected_ceil = (expected_total_bytes + CHUNK_SIZE_V1 - 1) // CHUNK_SIZE_V1
    if (
        end_total != expected_total_bytes
        or end_count != expected_data_count
        or not (0 <= expected_total_bytes <= MAX_PLAINTEXT_BYTES)
        or not (0 <= expected_data_count <= MAX_DATA_RECORDS)
        or expected_data_count != expected_ceil
    ):
        raise RecordFormatError("END 结束认证记录中的总字节数或总块数与实际流不一致。")
    return end_total, end_count
