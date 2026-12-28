"""Tests for KDF allowlist, password UTF-8 rules, and V1 header parsing."""

from __future__ import annotations

import hashlib
import struct
import pytest

from aesgcm_security.constants import CHUNK_SIZE_V1, FORMAT_VERSION_V1, HEADER_LEN_V1, MAGIC, SUITE_ID_V1
from aesgcm_security.errors import (
    HeaderFormatError,
    KdfProfileError,
    PasswordPolicyError,
    UnsupportedVersionError,
)
from aesgcm_security.format_v1 import encode_header_v1, parse_header_v1
from aesgcm_security.kdf import (
    APPROVED_KDF_PROFILES,
    derive_file_key,
    encode_password_utf8,
    generate_nonce_prefix,
    generate_random_salt,
    validate_kdf_profile,
)


@pytest.mark.parametrize("profile_id", [1, 2, 3])
def test_derive_file_key_matches_stdlib_openssl_scrypt(profile_id: int) -> None:
    profile = APPROVED_KDF_PROFILES[profile_id]
    salt = bytes(range(32))
    password = "\ufeff中文口令-AES-GCM-Test! 123"
    key_crypto = derive_file_key(password, salt, profile_id)
    maxmem = 128 * profile.n * profile.r + 128 * profile.r * profile.p + 4 * 1024 * 1024
    key_stdlib = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=profile.n,
        r=profile.r,
        p=profile.p,
        maxmem=maxmem,
        dklen=32,
    )
    assert len(key_crypto) == 32
    assert key_crypto == key_stdlib


@pytest.mark.parametrize("bad_profile", [0, -1, 4, 999, 65535, True, False, "1"])
def test_unapproved_kdf_profiles_rejected_pre_kdf(bad_profile: object) -> None:
    with pytest.raises(KdfProfileError):
        validate_kdf_profile(bad_profile)  # type: ignore[arg-type]


def test_password_utf8_encoding_rules() -> None:
    assert encode_password_utf8("A") == b"A"
    assert encode_password_utf8("\ufeffA") == b"\xef\xbb\xbfA"
    assert encode_password_utf8(" A\x00 ") == b" A\x00 "
    # NFC vs NFD must NOT be normalized silently
    assert encode_password_utf8("\u00e9") != encode_password_utf8("e\u0301")
    assert len(encode_password_utf8("A" * 1024)) == 1024

    with pytest.raises(PasswordPolicyError):
        encode_password_utf8("")
    with pytest.raises(PasswordPolicyError):
        encode_password_utf8("A" * 1025)
    with pytest.raises(PasswordPolicyError):
        encode_password_utf8("密" * 342)  # 342 * 3 = 1026 bytes > 1024
    with pytest.raises(PasswordPolicyError):
        encode_password_utf8("bad\ud800surrogate")
    with pytest.raises(PasswordPolicyError):
        encode_password_utf8(b"bytes-not-str")  # type: ignore[arg-type]


def test_random_generators_length_and_uniqueness() -> None:
    salts = {generate_random_salt() for _ in range(16)}
    prefixes = {generate_nonce_prefix() for _ in range(16)}
    assert len(salts) == 16 and all(len(s) == 32 for s in salts)
    assert len(prefixes) == 16 and all(len(p) == 8 for p in prefixes)


def test_header_v1_roundtrip_and_strict_rejections() -> None:
    salt = b"\x11" * 32
    prefix = b"\x22" * 8
    header = encode_header_v1(kdf_profile_id=2, salt=salt, nonce_prefix=prefix)
    assert len(header.raw_bytes) == HEADER_LEN_V1 == 64

    parsed = parse_header_v1(header.raw_bytes)
    assert parsed == header

    # Short / long raw header
    with pytest.raises(HeaderFormatError):
        parse_header_v1(header.raw_bytes[:63])
    with pytest.raises(HeaderFormatError):
        parse_header_v1(header.raw_bytes + b"\x00")

    # Bad magic
    bad_magic = b"BADMAGIC" + header.raw_bytes[8:]
    with pytest.raises(HeaderFormatError):
        parse_header_v1(bad_magic)

    # Unknown version
    bad_ver = bytearray(header.raw_bytes)
    struct.pack_into(">H", bad_ver, 8, 2)
    with pytest.raises(UnsupportedVersionError):
        parse_header_v1(bytes(bad_ver))

    # Bad header_len
    bad_hlen = bytearray(header.raw_bytes)
    struct.pack_into(">H", bad_hlen, 10, 128)
    with pytest.raises(HeaderFormatError):
        parse_header_v1(bytes(bad_hlen))

    # Unknown suite_id
    bad_suite = bytearray(header.raw_bytes)
    struct.pack_into(">H", bad_suite, 12, 2)
    with pytest.raises(UnsupportedVersionError):
        parse_header_v1(bytes(bad_suite))

    # Unapproved kdf_profile_id (0 and 99)
    for bad_pid in (0, 99):
        bad_kdf = bytearray(header.raw_bytes)
        struct.pack_into(">H", bad_kdf, 14, bad_pid)
        with pytest.raises(KdfProfileError):
            parse_header_v1(bytes(bad_kdf))

    # Malicious chunk_size
    bad_chunk = bytearray(header.raw_bytes)
    struct.pack_into(">I", bad_chunk, 16, 64 * 1024 * 1024)
    with pytest.raises(HeaderFormatError):
        parse_header_v1(bytes(bad_chunk))

    # Nonzero flags
    bad_flags = bytearray(header.raw_bytes)
    struct.pack_into(">I", bad_flags, 20, 1)
    with pytest.raises(HeaderFormatError):
        parse_header_v1(bytes(bad_flags))
