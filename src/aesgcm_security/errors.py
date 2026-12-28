"""Sanitized exception hierarchy for AES-GCM File Security System.

No exception message may ever include passwords, derived keys, intermediate
secrets, or partial plaintext content.
"""

from __future__ import annotations


class AesGcmSecurityError(Exception):
    """Base error for all controlled security, format, and file-service failures."""

    category: str = "security_error"


class PasswordPolicyError(AesGcmSecurityError):
    """Password failed strict UTF-8 encoding or 1..1024 byte bounds."""

    category = "password_policy"


class HeaderFormatError(AesGcmSecurityError):
    """File header failed fixed-width structural or constant checks pre-KDF."""

    category = "header_format"


class UnsupportedVersionError(AesGcmSecurityError):
    """File header requested an unknown version or cryptographic suite."""

    category = "unsupported_version"


class KdfProfileError(AesGcmSecurityError):
    """Header or caller requested an unapproved or reserved kdf_profile_id."""

    category = "kdf_profile"


class RecordFormatError(AesGcmSecurityError):
    """Record prefix, ordering, bounds, END totals, or strict EOF check failed."""

    category = "record_format"


class AuthenticationFailedError(AesGcmSecurityError):
    """AEAD authentication tag verification failed (wrong password or tampering)."""

    category = "authentication_failed"


class RandomSourceError(AesGcmSecurityError):
    """Operating-system CSPRNG failed or returned an unexpected length."""

    category = "random_source"


class PathConflictError(AesGcmSecurityError):
    """Input/output paths are invalid, missing, directories, or alias the same file."""

    category = "path_conflict"


class OutputExistsError(AesGcmSecurityError):
    """Target output path already exists; overwriting is refused by default."""

    category = "output_exists"


class InputStabilityError(AesGcmSecurityError):
    """Input file is write-locked by another process or changed during reading."""

    category = "input_stability"


class OperationCancelledError(AesGcmSecurityError):
    """User cooperatively cancelled the task prior to final commit."""

    category = "cancelled"


class CleanupFailedError(AesGcmSecurityError):
    """Operation failed/cancelled and temporary output file cleanup also failed."""

    category = "cleanup_failed"

    def __init__(self, message: str, *, residual_path: str, cause_category: str) -> None:
        super().__init__(message)
        self.residual_path = residual_path
        self.cause_category = cause_category


class FileIoError(AesGcmSecurityError):
    """Filesystem I/O error such as disk full, permission denied, or broken device."""

    category = "file_io"
