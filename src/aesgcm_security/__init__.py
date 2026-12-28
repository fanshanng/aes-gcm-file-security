"""AES-GCM File Security System — Core Package."""

from .constants import (
    CHUNK_SIZE_V1,
    DEFAULT_EXTENSION,
    DEFAULT_KDF_PROFILE_ID,
    FORMAT_VERSION_V1,
    HEADER_LEN_V1,
    MAX_CIPHERTEXT_BYTES,
    MAX_DATA_RECORDS,
    MAX_PLAINTEXT_BYTES,
    MIN_CIPHERTEXT_BYTES,
)
from .errors import (
    AesGcmSecurityError,
    AuthenticationFailedError,
    CleanupFailedError,
    FileIoError,
    HeaderFormatError,
    InputStabilityError,
    KdfProfileError,
    OperationCancelledError,
    OutputExistsError,
    PasswordPolicyError,
    PathConflictError,
    RandomSourceError,
    RecordFormatError,
    UnsupportedVersionError,
)
from .file_service import CancelController, FileOperationResult, decrypt_file, encrypt_file
from .kdf import APPROVED_KDF_PROFILES, KdfProfile

__version__ = "1.0.0"

__all__ = [
    "APPROVED_KDF_PROFILES",
    "AesGcmSecurityError",
    "AuthenticationFailedError",
    "CHUNK_SIZE_V1",
    "CancelController",
    "CleanupFailedError",
    "DEFAULT_EXTENSION",
    "DEFAULT_KDF_PROFILE_ID",
    "FORMAT_VERSION_V1",
    "FileIoError",
    "FileOperationResult",
    "HEADER_LEN_V1",
    "HeaderFormatError",
    "InputStabilityError",
    "KdfProfile",
    "KdfProfileError",
    "MAX_CIPHERTEXT_BYTES",
    "MAX_DATA_RECORDS",
    "MAX_PLAINTEXT_BYTES",
    "MIN_CIPHERTEXT_BYTES",
    "OperationCancelledError",
    "OutputExistsError",
    "PasswordPolicyError",
    "PathConflictError",
    "RandomSourceError",
    "RecordFormatError",
    "UnsupportedVersionError",
    "__version__",
    "decrypt_file",
    "encrypt_file",
]
