"""Tests for Complete negative tampering, structural corruption, and EOF matrix."""

from __future__ import annotations

import io
import struct
import pytest

from aesgcm_security.constants import CHUNK_SIZE_V1, HEADER_LEN_V1, RECORD_PREFIX_LEN
from aesgcm_security.crypto_engine import decrypt_stream_v1, encrypt_stream_v1
from aesgcm_security.errors import (
    AesGcmSecurityError,
    AuthenticationFailedError,
    HeaderFormatError,
    RecordFormatError,
)


def _make_cipher(sizes_bytes: int, password: str = "TestPass#2026") -> bytes:
    data = (b"0123456789abcdef" * ((sizes_bytes + 15) // 16))[:sizes_bytes]
    out = io.BytesIO()
    encrypt_stream_v1(io.BytesIO(data), out, password=password, kdf_profile_id=1)
    return out.getvalue()


def _split_records(ciphertext: bytes) -> tuple[bytes, list[bytes]]:
    header = ciphertext[:HEADER_LEN_V1]
    pos = HEADER_LEN_V1
    records: list[bytes] = []
    while pos < len(ciphertext):
        prefix = ciphertext[pos : pos + RECORD_PREFIX_LEN]
        _, _, _, _, plain_len, _ = struct.unpack(">BBHIII", prefix)
        rec_len = RECORD_PREFIX_LEN + plain_len + 16
        records.append(ciphertext[pos : pos + rec_len])
        pos += rec_len
    assert pos == len(ciphertext)
    return header, records


def _assert_decrypt_fails(
    corrupted: bytes,
    expected_exc: type[AesGcmSecurityError],
    password: str = "TestPass#2026",
) -> None:
    out = io.BytesIO()
    with pytest.raises(expected_exc) as exc_info:
        decrypt_stream_v1(io.BytesIO(corrupted), out, password=password)
    # Must NEVER leak password in error message
    assert password not in str(exc_info.value)


def test_wrong_password_rejected() -> None:
    ct = _make_cipher(1024)
    _assert_decrypt_fails(ct, AuthenticationFailedError, password="WrongPassword")


def test_empty_file_tampering_and_truncation() -> None:
    ct_empty = _make_cipher(0)
    assert len(ct_empty) == 112
    # Header-only without END
    _assert_decrypt_fails(ct_empty[:64], RecordFormatError)
    # Truncated END tag
    _assert_decrypt_fails(ct_empty[:-1], RecordFormatError)
    # Flip 1 bit in END ciphertext
    flipped = bytearray(ct_empty)
    flipped[85] ^= 0x01
    _assert_decrypt_fails(bytes(flipped), AuthenticationFailedError)
    # Flip 1 bit in header salt (detected by AAD / wrong derived key)
    flipped_salt = bytearray(ct_empty)
    flipped_salt[30] ^= 0x80
    _assert_decrypt_fails(bytes(flipped_salt), AuthenticationFailedError)
    # Flip 1 bit in header nonce_prefix
    flipped_prefix = bytearray(ct_empty)
    flipped_prefix[60] ^= 0x01
    _assert_decrypt_fails(bytes(flipped_prefix), AuthenticationFailedError)


def test_multi_chunk_structural_attacks() -> None:
    # 2 full 4 MiB chunks + 1 short 100-byte chunk => 3 DATA records + 1 END record
    total_plain = 2 * CHUNK_SIZE_V1 + 100
    ct = _make_cipher(total_plain)
    header, recs = _split_records(ct)
    assert len(recs) == 4  # DATA[0], DATA[1], DATA[2], END[3]
    d0, d1, d2, end_rec = recs

    # 1. Delete first DATA chunk
    _assert_decrypt_fails(header + d1 + d2 + end_rec, RecordFormatError)
    # 2. Delete middle DATA chunk
    _assert_decrypt_fails(header + d0 + d2 + end_rec, RecordFormatError)
    # 3. Delete final DATA chunk (END index=3 != expected 2)
    _assert_decrypt_fails(header + d0 + d1 + end_rec, RecordFormatError)
    # 4. Duplicate DATA[0]
    _assert_decrypt_fails(header + d0 + d0 + d1 + d2 + end_rec, RecordFormatError)
    # 5. Reorder DATA[1] and DATA[0]
    _assert_decrypt_fails(header + d1 + d0 + d2 + end_rec, RecordFormatError)
    # 6. Re-index DATA[1] to index=0 after deleting DATA[0] -> caught by AAD/Nonce!
    d1_reindexed = bytearray(d1)
    struct.pack_into(">I", d1_reindexed, 4, 0)
    _assert_decrypt_fails(header + bytes(d1_reindexed) + d2 + end_rec, AuthenticationFailedError)
    # 7. Missing END record (valid prefix truncation after DATA[2])
    _assert_decrypt_fails(header + d0 + d1 + d2, RecordFormatError)
    # 8. Duplicate END record
    _assert_decrypt_fails(ct + end_rec, RecordFormatError)
    # 9. Trailing 1 byte after END
    _assert_decrypt_fails(ct + b"\x00", RecordFormatError)
    # 10. Append another valid encrypted empty file
    _assert_decrypt_fails(ct + _make_cipher(0), RecordFormatError)
    # 11. Cross-file splice: header/END from file A, DATA[0] from file B with same password
    ct_b = _make_cipher(total_plain)
    _, recs_b = _split_records(ct_b)
    _assert_decrypt_fails(header + recs_b[0] + d1 + d2 + end_rec, AuthenticationFailedError)
    # 12. Reserved prefix field tampered
    d0_res = bytearray(d0)
    d0_res[1] = 1  # record_flags != 0
    _assert_decrypt_fails(header + bytes(d0_res) + d1 + d2 + end_rec, RecordFormatError)
    # 13. Bit flip in DATA[1] ciphertext and tag
    d1_ct_flip = bytearray(d1)
    d1_ct_flip[25] ^= 0x04
    _assert_decrypt_fails(header + d0 + bytes(d1_ct_flip) + d2 + end_rec, AuthenticationFailedError)
    d2_tag_flip = bytearray(d2)
    d2_tag_flip[-1] ^= 0x01
    _assert_decrypt_fails(header + d0 + d1 + bytes(d2_tag_flip) + end_rec, AuthenticationFailedError)
    # 14. Short DATA followed by another DATA (construct short d0 from smaller file, then d1)
    ct_small = _make_cipher(50)
    h_small, recs_small = _split_records(ct_small)
    d1_idx1 = bytearray(d1)  # already index=1
    _assert_decrypt_fails(h_small + recs_small[0] + bytes(d1_idx1) + recs_small[1], RecordFormatError)
