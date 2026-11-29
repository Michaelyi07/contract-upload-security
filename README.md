# contract-sec — Secure verification & quarantine for contract uploads

`validate_contract_file(stream, filename) -> ValidationResult` — the security
gate every contract file passes **before** being written to object storage
(integration point: the upload endpoint of work order DOC-003 calls this
function first; nothing else changes on that path).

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

## Run & test

```bash
python -m venv .venv
.venv/Scripts/pip install -r requirements.txt   # Linux/macOS: .venv/bin/pip

# Option A (docker compose) - start clamd, then run the suite
docker compose up -d clamd

# Option B - any local clamd listening on port 3310

python -m pytest tests -v
```

The EICAR test string (`samples/eicar.txt`) is the only virus sample in the
repo, per the order's constraint; all other samples are homemade and
fictional (`scripts/generate_samples.py` regenerates them).

## Sample inventory (14)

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
