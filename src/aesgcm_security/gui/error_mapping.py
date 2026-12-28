"""Map core exceptions to concise, non-sensitive Chinese GUI feedback."""

from __future__ import annotations

from ..errors import (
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


def describe_error_for_user(error: BaseException) -> tuple[str, str]:
    """Return (dialog_title, safe_detail_message) containing zero secret data."""
    if isinstance(error, OperationCancelledError):
        return ("已取消", "任务已取消，原文件未改动，临时文件已清理。")
    if isinstance(error, CleanupFailedError):
        return ("临时文件残留告警", f"{error}\n请手工删除该临时文件。")
    if isinstance(error, AuthenticationFailedError):
        return ("认证失败", "口令错误或文件已被篡改，未输出任何数据。")
    if isinstance(error, PasswordPolicyError):
        return ("口令无效", str(error))
    if isinstance(error, UnsupportedVersionError):
        return ("版本不支持", str(error))
    if isinstance(error, KdfProfileError):
        return ("参数档位被拒绝", str(error))
    if isinstance(error, HeaderFormatError):
        return ("文件头无效", "请确认输入为有效的 .agcm 加密文件。")
    if isinstance(error, RecordFormatError):
        return ("文件结构损坏", "检测到分块、结束记录或文件尾部异常，未输出任何数据。")
    if isinstance(error, OutputExistsError):
        return ("目标文件已存在", "默认拒绝覆盖已有文件，请更改输出路径。")
    if isinstance(error, PathConflictError):
        return ("路径无效", str(error))
    if isinstance(error, InputStabilityError):
        return ("输入文件被占用", "请关闭正在写入该文件的程序后重试。")
    if isinstance(error, RandomSourceError):
        return ("系统随机源异常", str(error))
    if isinstance(error, FileIoError):
        return ("文件读写错误", "请检查磁盘空间与目录读写权限。")
    if isinstance(error, AesGcmSecurityError):
        return ("操作被拒绝", str(error))
    return ("运行异常", "发生内部错误，未完成临时输出已尝试清理，原文件未改动。")
