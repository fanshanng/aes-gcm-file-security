"""Tests for Frozen V1 compatibility baseline vectors."""

from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path

from aesgcm_security.crypto_engine import (
    _encrypt_stream_deterministic_for_tests,
    decrypt_stream_v1,
)

VECTORS_PATH = (
    Path(__file__).resolve().parents[1]
    / "docs"
    / "evidence"
    / "core-verification"
    / "v1-compatibility-vectors.json"
)


def test_frozen_v1_compatibility_vectors() -> None:
    assert VECTORS_PATH.is_file(), f"Missing frozen compatibility baseline: {VECTORS_PATH}"
    doc = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    assert doc["format_version"] == 1
    assert len(doc["vectors"]) >= 3

    for vec in doc["vectors"]:
        plaintext = bytes.fromhex(vec["plaintext_hex"])
        salt = bytes.fromhex(vec["salt_hex"])
        nonce_prefix = bytes.fromhex(vec["nonce_prefix_hex"])
        expected_ct = bytes.fromhex(vec["ciphertext_hex"])

        # 1. Verify current encoder reproduces exact frozen ciphertext byte-for-byte
        enc_buf = io.BytesIO()
        _encrypt_stream_deterministic_for_tests(
            io.BytesIO(plaintext),
            enc_buf,
            password=vec["password_synthetic"],
            kdf_profile_id=vec["kdf_profile_id"],
            fixed_salt=salt,
            fixed_nonce_prefix=nonce_prefix,
        )
        assert enc_buf.getvalue() == expected_ct
        assert hashlib.sha256(enc_buf.getvalue()).hexdigest() == vec["ciphertext_sha256"]

        # 2. Verify current decoder recovers exact plaintext from frozen ciphertext
        dec_buf = io.BytesIO()
        metrics = decrypt_stream_v1(
            io.BytesIO(expected_ct),
            dec_buf,
            password=vec["password_synthetic"],
            known_ciphertext_size=len(expected_ct),
        )
        assert dec_buf.getvalue() == plaintext
        assert metrics.data_record_count == vec["data_record_count"]
