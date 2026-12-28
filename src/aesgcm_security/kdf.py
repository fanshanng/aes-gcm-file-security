"""Approved V1 scrypt KDF profiles, password UTF-8 encoding, and CSPRNG helpers."""

from __future__ import annotations

from dataclasses import dataclass
import os

from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .constants import (
    KEY_LEN,
    NONCE_PREFIX_LEN,
    PASSWORD_MAX_UTF8_BYTES,
    PASSWORD_MIN_UTF8_BYTES,
    SALT_LEN,
)
from .errors import KdfProfileError, PasswordPolicyError, RandomSourceError


@dataclass(frozen=True, slots=True)
class KdfProfile:
    """Immutable specification of an approved V1 scrypt parameter set."""

    profile_id: int
    name: str
    label_zh: str
    n: int
    r: int
    p: int
    dklen: int = KEY_LEN

    @property
    def theoretical_mib(self) -> int:
        return (128 * self.n * self.r) // (1024 * 1024)


APPROVED_KDF_PROFILES: dict[int, KdfProfile] = {
    1: KdfProfile(
        profile_id=1,
        name="v1-interactive-standard",
        label_zh="标准交互档 (N=2^15, 32 MiB)",
        n=32_768,
        r=8,
        p=1,
        dklen=KEY_LEN,
    ),
    2: KdfProfile(
        profile_id=2,
        name="v1-interactive-strong",
        label_zh="增强交互档 (N=2^16, 64 MiB)",
        n=65_536,
        r=8,
        p=1,
        dklen=KEY_LEN,
    ),
    3: KdfProfile(
        profile_id=3,
        name="v1-high-security-desktop",
        label_zh="高强度桌面档 (N=2^17, 128 MiB)",
        n=131_072,
        r=8,
        p=1,
        dklen=KEY_LEN,
    ),
}


def validate_kdf_profile(profile_id: int) -> KdfProfile:
    """Validate kdf_profile_id against the local frozen V1 allowlist pre-KDF."""
    if isinstance(profile_id, bool) or not isinstance(profile_id, int):
        raise KdfProfileError("KDF 配置标识类型非法。")
    profile = APPROVED_KDF_PROFILES.get(profile_id)
    if profile is None:
        raise KdfProfileError(
            f"不支持或未获批准的 KDF 配置标识 ({profile_id})；仅允许已批准白名单。"
        )
    return profile


def encode_password_utf8(password: str) -> bytes:
    """Encode password string strictly as UTF-8 within 1..1024 bytes.

    Adds no BOM, preserves user-supplied U+FEFF/spaces/NUL, performs no Unicode
    normalization or case folding, and rejects lone surrogate code points.
    """
    if not isinstance(password, str):
        raise PasswordPolicyError("密码输入必须为文本字符串。")
    try:
        encoded = password.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise PasswordPolicyError("密码包含非法 Unicode 代理码点，无法按 UTF-8 编码。") from exc
    byte_len = len(encoded)
    if byte_len < PASSWORD_MIN_UTF8_BYTES:
        raise PasswordPolicyError("密码不能为空（至少需要 1 个 UTF-8 字节）。")
    if byte_len > PASSWORD_MAX_UTF8_BYTES:
        raise PasswordPolicyError(
            f"密码 UTF-8 编码长度超出上限（最大 {PASSWORD_MAX_UTF8_BYTES} 字节，当前 {byte_len} 字节）。"
        )
    return encoded


def _os_random_exact(length: int, label: str) -> bytes:
    try:
        data = os.urandom(length)
    except Exception as exc:
        raise RandomSourceError(f"操作系统密码学随机源生成 {label} 失败。") from exc
    if not isinstance(data, bytes) or len(data) != length:
        raise RandomSourceError(f"操作系统随机源返回的 {label} 长度异常。")
    return data


def generate_random_salt() -> bytes:
    """Generate an independent 32-byte random Salt from OS CSPRNG."""
    return _os_random_exact(SALT_LEN, "Salt")


def generate_nonce_prefix() -> bytes:
    """Generate an independent 8-byte random Nonce prefix from OS CSPRNG."""
    return _os_random_exact(NONCE_PREFIX_LEN, "Nonce 前缀")


def derive_file_key(password: str, salt: bytes, profile_id: int) -> bytes:
    """Validate profile/password/salt bounds and derive a 256-bit file key via scrypt."""
    profile = validate_kdf_profile(profile_id)
    pw_bytes = encode_password_utf8(password)
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != SALT_LEN:
        raise KdfProfileError("KDF Salt 长度必须严格为 32 字节。")

    kdf = Scrypt(
        salt=bytes(salt),
        length=profile.dklen,
        n=profile.n,
        r=profile.r,
        p=profile.p,
    )
    key = kdf.derive(pw_bytes)
    if not isinstance(key, bytes) or len(key) != KEY_LEN:
        raise KdfProfileError("KDF 派生密钥长度异常。")
    return key
