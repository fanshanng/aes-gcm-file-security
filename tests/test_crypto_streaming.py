"""Tests for & 4 MiB streaming boundaries, short reads, and vectors."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import pytest

from aesgcm_security.constants import CHUNK_SIZE_V1, MIN_CIPHERTEXT_BYTES
from aesgcm_security.crypto_engine import (
    _encrypt_stream_deterministic_for_tests,
    decrypt_stream_v1,
    encrypt_stream_v1,
)
from aesgcm_security.errors import RecordFormatError


class FragmentedReader(io.RawIOBase):
    """Simulate arbitrary short OS reads (e.g. 700 KB at a time) to test read loop."""

    def __init__(self, payload: bytes, max_step: int = 700_003) -> None:
        self._buf = memoryview(payload)
        self._pos = 0
        self._max_step = max_step

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if self._pos >= len(self._buf):
            return b""
        if size is None or size < 0:
            size = len(self._buf) - self._pos
        step = min(size, self._max_step, len(self._buf) - self._pos)
        out = bytes(self._buf[self._pos : self._pos + step])
        self._pos += step
        return out


@pytest.mark.parametrize(
    "plain_size,expected_chunks",
    [
        (0, 0),
        (1, 1),
        (4095, 1),
        (CHUNK_SIZE_V1 - 1, 1),
        (CHUNK_SIZE_V1, 1),
        (CHUNK_SIZE_V1 + 1, 2),
        (2 * CHUNK_SIZE_V1, 2),
        (2 * CHUNK_SIZE_V1 + 137, 3),
    ],
)
def test_streaming_roundtrip_all_chunk_boundaries(
    plain_size: int, expected_chunks: int
) -> None:
    pattern = hashlib.sha256(f"seed-{plain_size}".encode("ascii")).digest()
    repeats = (plain_size + len(pattern) - 1) // len(pattern)
    plaintext = (pattern * repeats)[:plain_size]
    expected_sha256 = hashlib.sha256(plaintext).hexdigest()

    cipher_buf = io.BytesIO()
    enc_metrics = encrypt_stream_v1(
        FragmentedReader(plaintext),  # type: ignore[arg-type]
        cipher_buf,
        password="Correct-Horse-Battery-Staple-口令",
        kdf_profile_id=1,
        expected_plaintext_size=plain_size,
    )
    ciphertext = cipher_buf.getvalue()
    expected_cipher_len = MIN_CIPHERTEXT_BYTES + plain_size + 32 * expected_chunks
    assert len(ciphertext) == expected_cipher_len
    assert enc_metrics.data_record_count == expected_chunks
    assert enc_metrics.plaintext_bytes == plain_size
    assert enc_metrics.ciphertext_bytes == expected_cipher_len

    out_buf = io.BytesIO()
    dec_metrics = decrypt_stream_v1(
        FragmentedReader(ciphertext, max_step=500_009),  # type: ignore[arg-type]
        out_buf,
        password="Correct-Horse-Battery-Staple-口令",
        known_ciphertext_size=len(ciphertext),
    )
    recovered = out_buf.getvalue()
    assert len(recovered) == plain_size
    assert hashlib.sha256(recovered).hexdigest() == expected_sha256
    assert dec_metrics.data_record_count == expected_chunks


def test_oversize_plaintext_precheck_rejected() -> None:
    with pytest.raises(RecordFormatError):
        encrypt_stream_v1(
            io.BytesIO(b"x"),
            io.BytesIO(),
            password="pass",
            expected_plaintext_size=4096 * CHUNK_SIZE_V1 + 1,
        )


def test_deterministic_v1_vector_reproducibility() -> None:
    salt = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    prefix = bytes.fromhex("a0a1a2a3a4a5a6a7")
    plaintext = b"AES-GCM File Security System V1 Deterministic Vector"

    buf1 = io.BytesIO()
    buf2 = io.BytesIO()
    _encrypt_stream_deterministic_for_tests(
        io.BytesIO(plaintext),
        buf1,
        password="vector-password-v1",
        kdf_profile_id=1,
        fixed_salt=salt,
        fixed_nonce_prefix=prefix,
    )
    _encrypt_stream_deterministic_for_tests(
        io.BytesIO(plaintext),
        buf2,
        password="vector-password-v1",
        kdf_profile_id=1,
        fixed_salt=salt,
        fixed_nonce_prefix=prefix,
    )
    assert buf1.getvalue() == buf2.getvalue()

    recovered = io.BytesIO()
    decrypt_stream_v1(io.BytesIO(buf1.getvalue()), recovered, password="vector-password-v1")
    assert recovered.getvalue() == plaintext
