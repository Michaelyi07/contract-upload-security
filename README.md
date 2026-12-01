# contract-sec — Secure verification & quarantine for contract uploads

`validate_contract_file(stream, filename) -> ValidationResult` — the security
gate every contract file passes **before** being written to object storage
(integration point: the upload endpoint of work order DOC-003 calls this
function first; nothing else changes on that path).

## Delivery & verification guide (read this first)

- The delivery note on the platform is intentionally concise; the complete
  per-criterion evidence (real command outputs, engine version, ExifTool
  before/after, ClamAV daemon check) lives in **`VERIFICATION.md`** in this
  repository at the delivery commit referenced by the note.
- Acceptance criteria -> evidence map (each pinned by a named test):

| # | Criterion (order text) | Evidence in this repo |
|---|---|---|
| 1 | Encrypted PDFs, PDFs with JS, files carrying DOCX macros, over-compressed payloads, and renamed extensions each had a sample and were all rejected | 12 rejection samples in `samples/`; `tests/test_validator.py`: `test_encrypted_pdf_rejected`, `test_pdf_with_js_rejected`, `test_macro_docx_rejected`, `test_oversize_archive_docx_rejected`, `test_external_ole_docx_rejected`, `test_renamed_exe_as_pdf_rejected`, `test_renamed_jpg_as_pdf_rejected`, `test_renamed_zip_as_docx_rejected`, `test_too_many_pages_pdf_rejected`, `test_oversize_image_rejected`, `test_empty_file_rejected`, `test_truncated_pdf_rejected` |
| 2 | The standard AV test file was recognized and rejected by the AV engine | `test_eicar_rejected_by_real_clamav` — ClamAV runs as the `clamd` service from this repo's `docker-compose.yml`; that daemon returns `('FOUND', 'Eicar-Test-Signature')`, mapped to `scan_positive`. Evidence: `verification/pytest_raw.txt` (engine check + full pytest transcript from the docker-compose run) and `verification/docker_compose_ps.txt` |
| 3 | When the AV daemon is unavailable, the file enters the quarantine bin and returns the quarantine state | `test_clamd_unavailable_quarantines` (mocked connection error; file physically written to quarantine dir, `quarantined=True`, `error_code=quarantined`) + `test_quarantine_audit_log_has_no_content_bytes` |
| 4 | JPG has no EXIF field after storage | `test_jpg_stored_without_exif` (through the public entry; `result.sanitized_bytes` — the storage payload — decodes with zero EXIF tags); ExifTool 13.64 before/after output in `VERIFICATION.md` |

- Reproduce everything: `pip install -r requirements.txt`, `docker compose up
  -d` (clamd service on port 3310, wait for `healthy`), then `python -m pytest
  tests -v` (21 tests).

## Gates (in execution order)

1. **Magic bytes vs extension** — content sniffing (`%PDF-`, `PK\x03\x04`,
   `\xff\xd8\xff` JPEG, `\x89PNG`, plus `MZ`/ELF executable detection);
   mismatch -> `extension_mismatch`, unrecognized -> `unsupported_type`.
2. **PDF rules** (pypdf) — encrypted -> `pdf_encrypted` (re-upload guidance);
   `/JavaScript`, `/JS`, `/Launch`, `/SubmitForm` actions in the catalog,
   `/OpenAction`, or page annotations -> `pdf_forbidden_action`; more than
   60 pages -> `pdf_too_many_pages`; unparseable -> `pdf_corrupt`.
3. **DOCX rules** (zip inspection) — `word/vbaProject.bin` -> `docx_macro`;
   external-target OLE relationships or `word/embeddings/` entries ->
   `docx_external_ole`; streamed accounting of declared uncompressed sizes
   (incremental ZipInfo reads, the bomb is never buffered) exceeding 100 MB
   -> `oversize_archive`.
4. **Image rules** (Pillow) — either side over 8000 px -> `image_too_large`
   (rejected before full-image decode cost); otherwise EXIF metadata is
   stripped and the sanitized bytes are what continue down the pipeline
   (`result.sanitized_bytes` — that is the payload meant for storage).
5. **Virus scan** — ClamAV via clamd (`python-clamd`, `CLAMD_HOST` /
   `CLAMD_PORT` / `CLAMD_TIMEOUT` env vars, default timeout 30 s):
   `FOUND` -> `scan_positive` with the signature name; clamd unreachable
   -> the file is written to the quarantine bin (`QUARANTINE_DIR`), the
   result is `quarantined=True` with `error_code=quarantined`, and the
   contract is marked `quarantine` — the identification pipeline is skipped
   for it. Scan-layer timeouts/errors -> `virus_scan_failed`.

Every rejection carries the unified `{"error_code", "message"}` pair in its
fields. The security audit log (`contract_sec.audit` logger) records the
file's SHA-256 hash + reason **only** — never file content.

The `quarantine/` directory is a **runtime output** (gitignored): when clamd
is unreachable, `test_clamd_unavailable_quarantines` writes a copy of the
rejected file there and asserts its audit line contains no content bytes.
Any files present in that directory are forensic leftovers of a local test
run, not delivery artefacts; they are excluded from the repository.

## Run & test

```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt   # Linux/macOS: .venv/bin/pip

# start the ClamAV daemon from the shipped compose file, wait for "healthy"
docker compose up -d
docker compose ps

python -m pytest tests -v
```

`docker-compose.yml` pins `clamav/clamav:1.5.5` (the retired `clamav/clamd`
image has been replaced by the project's current official image, same port
3310 / same protocol / same 100 MB stream limits), publishes that port on the
loopback interface only (clamd has no authentication of its own) and probes
the healthcheck on `127.0.0.1` because `localhost` resolves to `::1` inside
that container.

The EICAR test string (`samples/eicar.txt`) is the only virus sample in the
repo, per the order's constraint; all other samples are homemade and
fictional (`scripts/generate_samples.py` regenerates them).

## Sample inventory (15)

| File | Gate |
|---|---|
| clean_60p.pdf | boundary: passes content gates (61 pages would fail) |
| encrypted.pdf | pdf_encrypted |
| pdf_with_js.pdf | pdf_forbidden_action |
| macro_docx.docx | docx_macro |
| external_ole.docx | docx_external_ole |
| oversize_archive.docx | oversize_archive (113 KB file, 110 MB uncompressed) |
| renamed_exe_as_pdf.pdf | extension_mismatch (MZ magic) |
| renamed_jpg_as_pdf.pdf | extension_mismatch (JPEG magic, .pdf name) |
| renamed_zip_as_docx.docx | docx_corrupt (plain zip with a .docx name) |
| too_many_pages_61p.pdf | pdf_too_many_pages |
| oversize_8001x100.jpg | image_too_large |
| photo_with_exif.jpg | passes gates; EXIF stripped before storage |
| empty.pdf | empty_file |
| truncated.pdf | pdf_corrupt |
| eicar.txt | scan_positive by ClamAV (scan layer) |

## Environment variables

| Var | Default | Purpose |
|---|---|---|
| `CLAMD_HOST` / `CLAMD_PORT` | 127.0.0.1 / 3310 | clamd socket |
| `CLAMD_TIMEOUT` | 30 | scan timeout (s) |
| `QUARANTINE_DIR` | ./quarantine | quarantine bin location |
