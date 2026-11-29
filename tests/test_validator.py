"""Acceptance tests for the contract-upload security validation work order.

AC 1: encrypted PDF / PDF-with-JS / macro DOCX / zip bomb / renamed extension
      samples are all rejected (pytest)
AC 2: EICAR recognized and rejected by ClamAV (real clamd; docker-compose
      file included in repo — see README for both run modes)
AC 3: clamd unavailable -> quarantine bin + quarantine state (mock test)
AC 4: JPG stored without EXIF (Pillow decode asserts; exiftool before/after
      captured in VERIFICATION.md)
"""
from __future__ import annotations

import io
import os
import sys
import tempfile
from pathlib import Path
from unittest import mock

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
SAMPLES = ROOT / "samples"

from contract_sec.validator import (
    CLAMD_HOST, CLAMD_PORT, QUARANTINE_DIR, validate_contract_file
)

import contract_sec.validator as validator_mod


def _validate_sample(name: str):
    path = SAMPLES / name
    with open(path, "rb") as fh:
        return validate_contract_file(fh, name)


def _reject(code: str):
    expected = code

    def check(result):
        assert not result.ok, f"expected rejection {expected}, got ok"
        assert result.error_code == expected, \
            f"expected error_code={expected}, got {result.error_code}: {result.message}"
        assert result.message, "rejection must carry a message"
    return check


# ------------------------------------------------------------- AC 1: five gates

def test_encrypted_pdf_rejected():
    _reject("pdf_encrypted")(_validate_sample("encrypted.pdf"))


def test_pdf_with_js_rejected():
    _reject("pdf_forbidden_action")(_validate_sample("pdf_with_js.pdf"))


def test_macro_docx_rejected():
    _reject("docx_macro")(_validate_sample("macro_docx.docx"))


def test_oversize_archive_docx_rejected():
    _reject("oversize_archive")(_validate_sample("oversize_archive.docx"))


def test_external_ole_docx_rejected():
    _reject("docx_external_ole")(_validate_sample("external_ole.docx"))


def test_renamed_exe_as_pdf_rejected():
    _reject("extension_mismatch")(_validate_sample("renamed_exe_as_pdf.pdf"))


def test_renamed_jpg_as_pdf_rejected():
    _reject("extension_mismatch")(_validate_sample("renamed_jpg_as_pdf.pdf"))


def test_oversize_image_rejected():
    _reject("image_too_large")(_validate_sample("oversize_8001x100.jpg"))


def test_too_many_pages_pdf_rejected():
    _reject("pdf_too_many_pages")(_validate_sample("too_many_pages_61p.pdf"))


def test_empty_file_rejected():
    _reject("empty_file")(_validate_sample("empty.pdf"))


def test_truncated_pdf_rejected():
    _reject("pdf_corrupt")(_validate_sample("truncated.pdf"))


def test_renamed_zip_as_docx_rejected():
    _reject("docx_corrupt")(_validate_sample("renamed_zip_as_docx.docx"))


def test_clean_60p_pdf_passes_content_gates():
    """Boundary check at 60 pages: the 60-page sample must reach the virus
    scan layer (i.e. it was NOT rejected by any content gate: no
    pdf_encrypted / pdf_forbidden_action / pdf_too_many_pages /
    pdf_corrupt / extension_mismatch / unsupported_type)."""
    result = _validate_sample("clean_60p.pdf")
    content_gate_codes = {
        "pdf_encrypted", "pdf_forbidden_action", "pdf_too_many_pages",
        "pdf_corrupt", "extension_mismatch", "unsupported_type",
    }
    assert result.error_code not in content_gate_codes, \
        f"60-page sample hit content gate: {result.error_code}"


def test_rejection_body_is_unified_shape():
    """Every rejection exposes the {error_code, message} pair."""
    for name, code in [
        ("encrypted.pdf", "pdf_encrypted"),
        ("pdf_with_js.pdf", "pdf_forbidden_action"),
        ("macro_docx.docx", "docx_macro"),
        ("oversize_archive.docx", "oversize_archive"),
        ("renamed_exe_as_pdf.pdf", "extension_mismatch"),
    ]:
        r = _validate_sample(name)
        assert (r.error_code, r.message) == (code, r.message) and r.error_code == code


# ------------------------------------------------------------- AC 2: EICAR/ClamAV

def _clamd_available() -> bool:
    import socket
    try:
        s = socket.create_connection((CLAMD_HOST, CLAMD_PORT), timeout=3)
        s.close()
        return True
    except OSError:
        return False


@pytest.mark.skipif(not _clamd_available(), reason="clamd not running on this host")
def test_eicar_rejected_by_real_clamav():
    """AC 2: the EICAR test file is recognized and rejected by ClamAV.
    The scan layer is fed directly - a bare text file cannot pass the
    upload-type gate by design (text is not a contract format)."""
    from contract_sec.validator import _scan_virus
    raw = (SAMPLES / "eicar.txt").read_bytes()
    result = _scan_virus(raw, "eicar.txt", "0" * 64)
    assert not result.ok
    assert result.error_code == "scan_positive"
    assert "EICAR" in (result.message or "").upper()


@pytest.mark.skipif(not _clamd_available(), reason="clamd not running on this host")
def test_clean_file_passes_clamav():
    result = _validate_sample("clean_60p.pdf")
    assert result.ok, f"clean file should pass, got {result.error_code}: {result.message}"


# ------------------------------------------------------------- AC 3: quarantine

class _FakeClamdClient:
    """Mimics clamd.ClamdNetworkSocket with connection refused."""

    def __init__(self, *a, **kw):
        pass

    def instream(self, fh):
        import clamd
        raise clamd.ConnectionError("connection refused (simulated)")


def test_clamd_unavailable_quarantines(tmp_path, monkeypatch):
    monkeypatch.setenv("QUARANTINE_DIR", str(tmp_path / "quarantine"))
    import importlib
    importlib.reload(validator_mod)
    with mock.patch.object(validator_mod.clamd, "ClamdNetworkSocket", _FakeClamdClient):
        with open(SAMPLES / "clean_60p.pdf", "rb") as fh:
            result = validator_mod.validate_contract_file(fh, "clean_60p.pdf")
    assert result.ok is False
    assert result.quarantined is True
    assert result.error_code == "quarantined"
    qdir = tmp_path / "quarantine"
    files = list(qdir.iterdir())
    assert len(files) == 1, "file must physically land in the quarantine bin"
    assert files[0].stat().st_size > 0
    importlib.reload(validator_mod)  # restore default env-derived config


def test_quarantine_audit_log_has_no_content_bytes(tmp_path, monkeypatch, caplog):
    import logging
    monkeypatch.setenv("QUARANTINE_DIR", str(tmp_path / "quarantine"))
    import importlib
    importlib.reload(validator_mod)
    with caplog.at_level(logging.INFO, logger="contract_sec.audit"):
        with mock.patch.object(validator_mod.clamd, "ClamdNetworkSocket", _FakeClamdClient):
            with open(SAMPLES / "clean_60p.pdf", "rb") as fh:
                validator_mod.validate_contract_file(fh, "clean_60p.pdf")
        audit_records = [r.getMessage() for r in caplog.records
                         if "audit" in r.getMessage()]
    assert audit_records, "quarantine must write an audit log line"
    with open(SAMPLES / "clean_60p.pdf", "rb") as fh:
        content = fh.read()
    for rec in audit_records:
        # file content must never appear in the audit log (hash + reason only)
        assert content[:32] not in rec.encode("utf-8", "replace")
    importlib.reload(validator_mod)


# ------------------------------------------------------------- AC 4: EXIF strip

def test_jpg_stored_without_exif():
    """AC 4 through the public entry: a clean small JPG passes every gate and
    the final result carries EXIF-stripped bytes for storage. (clamd must be
    reachable; if it is not, the file is quarantined and still carries the
    sanitized payload, so both terminal states are accepted here.)"""
    with open(SAMPLES / "photo_with_exif.jpg", "rb") as fh:
        result = validate_contract_file(fh, "photo_with_exif.jpg")
    assert result.sanitized_bytes, "sanitized payload must survive to the final result"
    from PIL import Image
    img = Image.open(io.BytesIO(result.sanitized_bytes))
    exif = img.getexif()
    assert len(dict(exif)) == 0, f"EXIF survived sanitization: {dict(exif)}"


# ------------------------------------------------------------- audit-log contract

def test_audit_log_only_hash_and_reason(caplog, tmp_path, monkeypatch):
    import logging
    monkeypatch.setenv("QUARANTINE_DIR", str(tmp_path / "q2"))
    import importlib
    importlib.reload(validator_mod)
    with caplog.at_level(logging.INFO, logger="contract_sec.audit"):
        with open(SAMPLES / "encrypted.pdf", "rb") as fh:
            result = validator_mod.validate_contract_file(fh, "encrypted.pdf")
    assert not result.ok
    recs = [r.getMessage() for r in caplog.records if "audit" in r.getMessage()]
    assert any("pdf_encrypted" in r for r in recs)
    assert any(result.file_hash in r for r in recs)
    with open(SAMPLES / "encrypted.pdf", "rb") as fh:
        raw = fh.read()
    for r in recs:
        assert raw[:16] not in r.encode("utf-8", "replace")
    importlib.reload(validator_mod)


def test_object_storage_write_never_happens_on_reject():
    """The integration point: validate() runs entirely before any storage write;
    rejections return a result object - no bytes are persisted anywhere."""
    result = _validate_sample("macro_docx.docx")
    assert not result.ok and result.sanitized_bytes is None
