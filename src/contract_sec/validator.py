"""validate_contract_file(stream, filename) -> ValidationResult.

Security gate that runs before a contract file is written to object storage:
1) magic bytes vs extension, 2) PDF rules (encrypted / JS+Launch actions /
60-page limit), 3) DOCX rules (macros, external OLE, zip-bomb accounting),
4) images (dimension limit + EXIF strip), 5) ClamAV (clamd) virus scan with
quarantine fallback. Every rejection returns the unified
{"error_code": ..., "message": ...} body; audit log records hash + reason
only, never file content.
"""
from __future__ import annotations

import hashlib
import io
import logging
import os
import socket
import time
import zipfile
from dataclasses import dataclass, field
from typing import BinaryIO

import clamd

logger = logging.getLogger("contract_sec.audit")

# ---------------------------------------------------------------- configuration
CLAMD_HOST = os.environ.get("CLAMD_HOST", "localhost")
CLAMD_PORT = int(os.environ.get("CLAMD_PORT", "3310"))
CLAMD_TIMEOUT = float(os.environ.get("CLAMD_TIMEOUT", "30"))
QUARANTINE_DIR = os.environ.get("QUARANTINE_DIR", "./quarantine")

ALLOWED_EXTENSIONS = {"pdf", "docx", "jpg", "jpeg", "png"}
MAX_IMAGE_PIXELS = 8000
MAX_PDF_PAGES = 60
DOCX_UNCOMPRESSED_LIMIT = 100 * 1024 * 1024  # 100 MB

# ---------------------------------------------------------------- result types

@dataclass
class ValidationResult:
    ok: bool
    error_code: str | None = None
    message: str | None = None
    quarantined: bool = False
    sanitized_bytes: bytes | None = None   # EXIF-stripped image, when applicable
    file_hash: str | None = None
    meta: dict = field(default_factory=dict)


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _audit(action: str, file_hash: str, reason: str) -> None:
    """Security audit log: file hash + reason ONLY (never file content)."""
    logger.info("audit action=%s file_hash=%s reason=%s", action, file_hash, reason)


def _reject(error_code: str, message: str, file_hash: str) -> ValidationResult:
    _audit("reject", file_hash, error_code)
    return ValidationResult(ok=False, error_code=error_code, message=message, file_hash=file_hash)


# ---------------------------------------------------------------- magic bytes

def _magic_type(data: bytes) -> str | None:
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data.startswith(b"PK\x03\x04"):
        return "zip"   # docx lives inside
    if data.startswith(b"MZ"):
        return "exe"   # PE executable - never an allowed contract type
    if data.startswith(b"\x7fELF"):
        return "exe"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    return None


def _extension_type(filename: str) -> str | None:
    ext = filename.rsplit(".", 1)[-1].lower() if "." in filename else ""
    if ext == "jpeg":
        return "jpg"
    return ext if ext in ALLOWED_EXTENSIONS else ext or None


def _check_magic_bytes(data: bytes, filename: str, file_hash: str):
    real = _magic_type(data)
    declared = _extension_type(filename)
    if real is None:
        return _reject("unsupported_type",
                       "file content is not a recognized PDF/DOCX/JPG/PNG stream", file_hash)
    if real == "exe":
        return _reject("extension_mismatch",
                       f"declared extension '{declared}' does not match real content type "
                       "('executable' by magic bytes)", file_hash)
    # DOCX and the quarantine folder are zips; executable-looking content is dead here
    if real == "zip":
        if declared not in ("docx",):
            return _reject("extension_mismatch",
                           f"declared extension '{declared}' does not match zip content", file_hash)
        return None
    expected = "jpg" if declared in ("jpg", "jpeg") else declared
    if declared not in ALLOWED_EXTENSIONS:
        return _reject("extension_mismatch",
                       f"declared extension '{declared}' is not allowed", file_hash)
    if real != expected:
        return _reject("extension_mismatch",
                       f"declared extension '{declared}' does not match real content type "
                       f"('{real}' by magic bytes)", file_hash)
    return None


# ---------------------------------------------------------------- pdf checks

_FORBIDDEN_ACTION_TYPES = ("/JavaScript", "/Launch", "/SubmitForm")


def _action_forbidden(action) -> str | None:
    """Return the forbidden action type name if the action dict carries one."""
    if action is None:
        return None
    act = action.get_object()
    stype = str(act.get("/S", ""))
    if stype in _FORBIDDEN_ACTION_TYPES:
        return stype
    if "/JS" in act or "/JavaScript" in act:
        return stype or "/JS"
    return None


def _check_pdf(data: bytes, file_hash: str):
    from pypdf import PdfReader
    try:
        reader = PdfReader(io.BytesIO(data))
    except Exception:
        return _reject("pdf_corrupt", "PDF could not be parsed", file_hash)
    if reader.is_encrypted:
        return _reject("pdf_encrypted",
                       "PDF is password protected; remove the password and re-upload", file_hash)
    n_pages = len(reader.pages)
    if n_pages > MAX_PDF_PAGES:
        return _reject("pdf_too_many_pages",
                       f"PDF has {n_pages} pages, maximum allowed is {MAX_PDF_PAGES}", file_hash)
    root = reader.trailer["/Root"]
    for action_name in ("/JavaScript", "/JS", "/Launch", "/SubmitForm"):
        if action_name in root:
            return _reject("pdf_forbidden_action",
                           f"PDF contains forbidden action {action_name}", file_hash)
    open_action = root.get("/OpenAction")
    if open_action is not None:
        forbidden = _action_forbidden(open_action)
        if forbidden:
            return _reject("pdf_forbidden_action",
                           f"PDF /OpenAction contains forbidden action {forbidden}", file_hash)
    # walk page annotations for embedded JS / Launch actions too
    for page in reader.pages:
        annots = page.get("/Annots")
        if not annots:
            continue
        for annot in annots:
            obj = annot.get_object()
            forbidden = _action_forbidden(obj.get("/A"))
            if forbidden:
                return _reject("pdf_forbidden_action",
                               f"PDF annotation contains forbidden action {forbidden}", file_hash)
    return None


# ---------------------------------------------------------------- docx checks

def _iter_zip_sizes(zf: zipfile.ZipFile):
    """Incremental ZipInfo read: sum declared uncompressed sizes without buffering."""
    for info in zf.infolist():
        yield info


def _check_docx(data: bytes, file_hash: str):
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return _reject("docx_corrupt", "DOCX is not a valid zip container", file_hash)
    names = zf.namelist()
    if "word/document.xml" not in names:
        return _reject("docx_corrupt",
                       "zip content is not an Office Open XML document (word/document.xml missing)",
                       file_hash)
    if any(name == "word/vbaProject.bin" for name in names):
        return _reject("docx_macro",
                       "DOCX contains VBA macros (vbaProject.bin)", file_hash)
    total = 0
    for info in _iter_zip_sizes(zf):
        total += info.file_size
        if total > DOCX_UNCOMPRESSED_LIMIT:
            return _reject("oversize_archive",
                           "uncompressed DOCX content exceeds the 100MB limit "
                           "(compression bomb suspected)", file_hash)
    # external-link OLE objects: external targets in document relationships
    ext_targets = set()
    for name in ("word/_rels/document.xml.rels", "word/_rels/settings.xml.rels"):
        if name in names:
            rels = zf.read(name).decode("utf-8", "replace")
            for token in ('TargetMode="External"', "TargetMode='External'"):
                if token in rels:
                    ext_targets.add(name)
    xml_blobs = " ".join(
        zf.read(n).decode("utf-8", "replace")
        for n in names if n.startswith("word/") and n.endswith(".xml")
    ).lower()
    if "oleobject" in xml_blobs and ext_targets:
        return _reject("docx_external_ole",
                       "DOCX contains an external-link OLE object", file_hash)
    if any(n.startswith("word/embeddings/") for n in names):
        return _reject("docx_external_ole",
                       "DOCX contains embedded/linked OLE objects", file_hash)
    return None


# ---------------------------------------------------------------- image checks

def _check_image(data: bytes, filename: str, file_hash: str):
    from PIL import Image, ImageOps
    try:
        img = Image.open(io.BytesIO(data))
        w, h = img.size
    except Exception:
        return _reject("image_corrupt", "image could not be decoded", file_hash)
    if w > MAX_IMAGE_PIXELS or h > MAX_IMAGE_PIXELS:
        return _reject("image_too_large",
                       f"image is {w}x{h}px; maximum allowed is {MAX_IMAGE_PIXELS}x{MAX_IMAGE_PIXELS}",
                       file_hash)
    stripped = ImageOps.exif_transpose(img.copy())
    stripped.info.pop("exif", None)
    out = io.BytesIO()
    fmt = "JPEG" if filename.lower().endswith((".jpg", ".jpeg")) else "PNG"
    save_kwargs = {"format": fmt}
    if fmt == "JPEG":
        save_kwargs["quality"] = 92
    stripped.save(out, **save_kwargs)
    _audit("sanitize", file_hash, "exif_stripped")
    meta = {"original_dimensions": [w, h], "format": fmt}
    return ValidationResult(ok=True, sanitized_bytes=out.getvalue(), file_hash=file_hash, meta=meta)


# ---------------------------------------------------------------- virus scan

class _QuarantineResult(Exception):
    def __init__(self, result: ValidationResult):
        self.result = result


def _write_quarantine(data: bytes, filename: str, file_hash: str) -> ValidationResult:
    os.makedirs(QUARANTINE_DIR, exist_ok=True)
    safe = f"{file_hash[:16]}_{os.path.basename(filename) or 'unnamed'}"
    path = os.path.join(QUARANTINE_DIR, safe)
    with open(path, "wb") as fh:
        fh.write(data)
    _audit("quarantine", file_hash, "clamd_unavailable")
    return ValidationResult(
        ok=False, error_code="quarantined",
        message="virus scan unavailable: file moved to quarantine, contract marked 'quarantine', "
                "identification pipeline skipped",
        quarantined=True, file_hash=file_hash, meta={"quarantine_path": path},
    )


def _scan_virus(data: bytes, filename: str, file_hash: str) -> ValidationResult:
    client = clamd.ClamdNetworkSocket(host=CLAMD_HOST, port=CLAMD_PORT, timeout=CLAMD_TIMEOUT)
    try:
        resp = client.instream(io.BytesIO(data))
    except (ConnectionError, socket.error, OSError, clamd.ConnectionError) as exc:
        # a timeout would also arrive as socket.timeout (an OSError subclass);
        # distinguish it: order requires "timeout 30s => failed", NOT quarantine
        if isinstance(exc, (TimeoutError, socket.timeout)):
            _audit("scan_failed", file_hash, "clamd timeout")
            return _reject("virus_scan_failed",
                           "virus scan timed out; file rejected", file_hash)
        raise _QuarantineResult(_write_quarantine(data, filename, file_hash)) from None
    except Exception as exc:
        # clamd present but scanning failed: treat as failure
        _audit("scan_failed", file_hash, f"clamd error: {type(exc).__name__}")
        return _reject("virus_scan_failed",
                       "virus scan failed; file rejected", file_hash)
    status = resp.get("stream", ("", ""))[0]
    if status != "OK":
        signature = resp.get("stream", ("", ""))[1]
        _audit("reject", file_hash, f"virus:{signature}")
        return _reject("scan_positive",
                       f"ClamAV identified: {signature}", file_hash)
    return ValidationResult(ok=True, file_hash=file_hash, meta={"clamd": "clean"})


# ---------------------------------------------------------------- entry point

def validate_contract_file(stream: BinaryIO, filename: str) -> ValidationResult:
    """Validate a contract upload stream before object-storage write.

    Returns ValidationResult; every rejection carries
    {"error_code", "message"} semantics in its fields. For images,
    result.sanitized_bytes holds the EXIF-stripped payload meant for storage -
    it survives through the virus-scan stage into the final result.
    """
    data = stream.read()
    file_hash = _sha256(data)

    if not data:
        return _reject("empty_file", "uploaded file is empty", file_hash)

    gate = _check_magic_bytes(data, filename, file_hash)
    if gate is not None:
        return gate

    kind = _magic_type(data)
    sanitized: bytes | None = None
    extra_meta: dict = {}
    if kind == "pdf":
        gate = _check_pdf(data, file_hash)
        if gate is not None:
            return gate
    elif kind == "zip":
        gate = _check_docx(data, file_hash)
        if gate is not None:
            return gate
    elif kind in ("jpg", "png"):
        result = _check_image(data, filename, file_hash)
        if not result.ok:
            return result
        data = result.sanitized_bytes  # EXIF-stripped bytes go to the virus scan
        sanitized = result.sanitized_bytes
        extra_meta = dict(result.meta)
        extra_meta["exif_stripped"] = True

    try:
        result = _scan_virus(data, filename, file_hash)
    except _QuarantineResult as qr:
        result = qr.result
        # quarantined bytes are the sanitized payload as well
        if sanitized is not None:
            result.sanitized_bytes = sanitized
            result.meta.update(extra_meta)
        return result
    if sanitized is not None:
        result.sanitized_bytes = sanitized
        result.meta.update(extra_meta)
    return result
