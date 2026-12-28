"""Unified entry point supporting native GUI startup and packaged exe self-verification."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from . import (
    AuthenticationFailedError,
    OutputExistsError,
    __version__,
    decrypt_file,
    encrypt_file,
)


def _run_self_test(work_dir: Path, report_out: Path | None = None) -> int:
    """Execute a fast, self-contained cryptographic & Windows publish verification."""
    work_dir.mkdir(parents=True, exist_ok=True)
    src = work_dir / "selftest_input.bin"
    enc = work_dir / "selftest_input.bin.agcm"
    dec = work_dir / "selftest_recovered.bin"

    for p in (src, enc, dec):
        if p.exists():
            p.unlink()

    payload = hashlib.sha256(b"aesgcm-exe-selftest").digest() * 4096  # 128 KiB
    src.write_bytes(payload)
    try:
        enc_res = encrypt_file(src, enc, "SelfTest-Synthetic-Pass#1", kdf_profile_id=1)
        dec_res = decrypt_file(enc, dec, "SelfTest-Synthetic-Pass#1")
        assert dec.read_bytes() == payload

        # Check overwrite refusal
        overwrite_refused = False
        try:
            decrypt_file(enc, dec, "SelfTest-Synthetic-Pass#1")
        except OutputExistsError:
            overwrite_refused = True
        assert overwrite_refused

        # Check tamper rejection & non-publication
        bad_dec = work_dir / "selftest_bad.bin"
        tampered = bytearray(enc.read_bytes())
        tampered[-10] ^= 0x55
        enc.write_bytes(bytes(tampered))
        tamper_rejected = False
        try:
            decrypt_file(enc, bad_dec, "SelfTest-Synthetic-Pass#1")
        except AuthenticationFailedError:
            tamper_rejected = True
        assert tamper_rejected and not bad_dec.exists()

        # Also verify PySide6 GUI MainWindow instantiates cleanly offscreen
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        from PySide6.QtWidgets import QApplication
        from .gui.main_window import MainWindow

        app = QApplication.instance() or QApplication([])
        win = MainWindow(show_modal_dialogs=False)
        win.show()
        app.processEvents()
        win.close()

        summary = {
            "self_test": "passed",
            "version": __version__,
            "frozen_exe": bool(getattr(sys, "frozen", False)),
            "plaintext_bytes": enc_res.metrics.plaintext_bytes,
            "ciphertext_bytes": enc_res.metrics.ciphertext_bytes,
            "decrypt_verified_bytes": dec_res.metrics.plaintext_bytes,
            "overwrite_refused": overwrite_refused,
            "tamper_rejected_without_partial_output": tamper_rejected,
            "gui_window_instantiated": True,
        }
        serialized = json.dumps(summary, ensure_ascii=False, indent=2)
        if report_out is not None:
            report_out.write_text(serialized + "\n", encoding="utf-8", newline="\n")
        if sys.stdout is not None:
            print(serialized)
        return 0
    finally:
        for p in (src, enc, dec):
            if p.exists():
                try:
                    p.unlink()
                except OSError:
                    pass


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    if "--self-test" in args_list:
        parser = argparse.ArgumentParser(prog="aesgcm-file-security")
        parser.add_argument("--self-test", action="store_true")
        parser.add_argument("--work-dir", required=True)
        parser.add_argument("--report-out")
        parsed = parser.parse_args(args_list)
        out_p = Path(parsed.report_out) if parsed.report_out else None
        return _run_self_test(Path(parsed.work_dir), out_p)

    from .gui.app import run_gui

    return run_gui([sys.argv[0], *args_list])


if __name__ == "__main__":
    raise SystemExit(main())
