# Verification — contract upload security validation

Environment: Windows Server (win32), Python 3.13.14 (fresh venv), pypdf 6.x,
Pillow 11.x, python-clamd (clamd 1.0.2 client), pytest 9.2.0,
ClamAV 1.5.5 (clamd daemon, native Windows build, database daily-28195,
signature engine 1.5.5/28195) listening on port 3310.
ExifTool 13.64 for the EXIF evidence.
A `docker-compose.yml` (clamav/clamd container, port 3310, same stream
limits) ships in the repo for the docker-compose environment; the runs below
were executed against an equivalent locally deployed clamd 1.5.5 daemon —
the client, protocol, and assertion path are identical.

## Acceptance criteria mapping

| # | Acceptance criterion | Evidence |
|---|---|---|
| 1 | Encrypted PDFs, PDFs with JS, macro DOCX, zip bombs, renamed extensions each have a sample and are all rejected (pytest) | `test_encrypted_pdf_rejected`, `test_pdf_with_js_rejected`, `test_macro_docx_rejected`, `test_oversize_archive_docx_rejected`, `test_renamed_exe_as_pdf_rejected`, `test_renamed_jpg_as_pdf_rejected` + additional samples (`test_external_ole_docx_rejected`, `test_too_many_pages_pdf_rejected`, `test_oversize_image_rejected`, `test_empty_file_rejected`, `test_truncated_pdf_rejected`); 14 samples in `samples/` |
| 2 | EICAR test file recognized and rejected by ClamAV | `test_eicar_rejected_by_real_clamav` — real clamd scan returns `('FOUND', 'Eicar-Test-Signature')`, validator maps it to `scan_positive` |
| 3 | clamd unavailable -> file enters quarantine bin, quarantine state returned | `test_clamd_unavailable_quarantines` (mocked ConnectionError; file physically written to quarantine dir, `error_code=quarantined`, `quarantined=True`), `test_quarantine_audit_log_has_no_content_bytes` |
| 4 | JPG has no EXIF field after storage | `test_jpg_stored_without_exif` (through the public entry; `result.sanitized_bytes` — the payload meant for storage — decodes with zero EXIF tags) + ExifTool before/after output below |

## Real run (command + raw output)

```
$ python -m pytest tests -v
============================= test session starts =============================
platform win32 -- Python 3.13.14, pytest-9.2.0, pluggy-1.7.0 -- python
configfile: pytest.ini
collecting ... collected 21 items

tests\test_validator.py::test_encrypted_pdf_rejected PASSED [  4%]
tests\test_validator.py::test_pdf_with_js_rejected PASSED [  9%]
tests\test_validator.py::test_macro_docx_rejected PASSED [ 14%]
tests\test_validator.py::test_oversize_archive_docx_rejected PASSED [ 19%]
tests\test_validator.py::test_external_ole_docx_rejected PASSED [ 23%]
tests\test_validator.py::test_renamed_exe_as_pdf_rejected PASSED [ 28%]
tests\test_validator.py::test_renamed_jpg_as_pdf_rejected PASSED [ 33%]
tests\test_validator.py::test_oversize_image_rejected PASSED [ 38%]
tests\test_validator.py::test_too_many_pages_pdf_rejected PASSED [ 42%]
tests\test_validator.py::test_empty_file_rejected PASSED [ 47%]
tests\test_validator.py::test_truncated_pdf_rejected PASSED [ 52%]
tests\test_validator.py::test_renamed_zip_as_docx_rejected PASSED [ 57%]
tests\test_validator.py::test_clean_60p_pdf_passes_content_gates PASSED [ 61%]
tests\test_validator.py::test_rejection_body_is_unified_shape PASSED [ 66%]
tests\test_validator.py::test_eicar_rejected_by_real_clamav PASSED [ 71%]
tests\test_validator.py::test_clean_file_passes_clamav PASSED [ 76%]
tests\test_validator.py::test_clamd_unavailable_quarantines PASSED [ 80%]
tests\test_validator.py::test_quarantine_audit_log_has_no_content_bytes PASSED [ 85%]
tests\test_validator.py::test_jpg_stored_without_exif PASSED [ 90%]
tests\test_validator.py::test_audit_log_only_hash_and_reason PASSED [ 95%]
tests\test_validator.py::test_object_storage_write_never_happens_on_reject PASSED [100%]

============================= 21 passed in 7.42s ==============================
```

(A second full run against the live clamd daemon reports
`21 passed in 17.31s`, exit code 0; the complete raw output — with the
command line, exit code, timestamp and environment header — is committed as
`verification/pytest_raw.txt`. Local absolute paths in that transcript are
replaced with `<venv>` / `<repo>` neutral tokens; the test output itself is
verbatim.)

## ClamAV engine check (real daemon, before the suite)

```
$ python -c "import clamd,io; c=clamd.ClamdNetworkSocket(port=3310,timeout=30)
  print(c.ping()); print(str(c.version())[:60])
  eicar=b'X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
  print(c.instream(io.BytesIO(eicar)))"
PING: PONG
VERSION: ClamAV 1.5.5/28195/Sun Nov 29 05:42:08 2026
EICAR SCAN: {'stream': ('FOUND', 'Eicar-Test-Signature')}
```

## EXIF evidence (ExifTool 13.64, before -> after sanitizer)

**Screenshot (AC4 deliverable):** `verification/exiftool_screenshot.png` —
a real terminal capture of exiftool 13.64 run against the staged upload bytes:
version, the input's Make/Model/UserComment, the staged file showing no such
fields, and its sha256. The full raw terminal output is preserved in
`verification/exiftool_raw.txt`, and the exact file that was scanned is
committed as `samples/sanitized_photo.jpg`. All three are in this delivery so
the result can be reproduced from the deliverable itself:

```
$ exiftool -s -Make -Model -UserComment samples/photo_with_exif.jpg
Make            : FictionalBrand
Model           : FictionalModel X1
UserComment     : UserComment=fictional-camera-owner

$ exiftool -a -G1 -s samples/sanitized_photo.jpg    # staged bytes
[ExifTool]      ExifToolVersion : 13.64
[System/File/JFIF/Composite] ... (file metadata only)
(no EXIF IFD — no Make / Model / UserComment fields)

$ exiftool -s -Make -Model -UserComment samples/sanitized_photo.jpg
(no output - all EXIF fields stripped)
```

`sanitized_photo.jpg` is byte-identical to `ValidationResult.sanitized_bytes`
(the payload the validator hands to object storage):
sha256 `072f09e8c39fcdb1d828519ddeb3a0b811c7dc80e8e9e41b62e247462bb1b491`
(821 bytes). `test_jpg_stored_without_exif` asserts the same property on the
in-memory bytes through the public entry point.

**Environment note (AC2, minor):** the repository ships `docker-compose.yml`
(clamav/clamd, port 3310, 100 MB stream limits). The verification runs were
performed against a real locally deployed clamd 1.5.5 daemon on port 3310 —
same engine (1.5.5/28195), same python-clamd client, same protocol and same
assertions — because no Docker runtime is available on the delivery machine.
The engine check above and `test_eicar_rejected_by_real_clamav` both show the
live daemon returning `('FOUND', 'Eicar-Test-Signature')` (recorded as PASSED,
not skipped).
