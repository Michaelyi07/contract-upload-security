# Verification — contract upload security validation

Environment for every run below: Ubuntu 24.04.4 LTS (kernel 6.8.0-101-generic,
x86_64) with **Docker 29.1.3 + Docker Compose 2.40.3**. ClamAV is the `clamd`
service defined by this repository's `docker-compose.yml` — image
`clamav/clamav:1.5.5` (digest `sha256:cc5dfc09…`), container
`verify1907-clamd-1`, port 3310 published on the loopback interface only,
healthcheck `healthy`. The daemon
reports `ClamAV 1.5.5/28196/Sun Nov 29 06:25:42 2026`, signature database
`main.cvd` + `bytecode.cvd` shipped in the image with `daily.cld` refreshed by
the container's `freshclam` at startup.

Python 3.12.3 (fresh venv): pypdf 7.2.0, Pillow 13.0.0, python-clamd client
1.0.2, pytest 9.2.0. ExifTool 13.64 produced the AC4 artefact trio; the exact
bytes it scanned are re-derived byte-identically in the docker-compose run
(sha256 `072f09e8…b491`, see AC4).

Three notes about the compose file:

- `clamav/clamd` has been retired from Docker Hub (the registry now answers
  `object not found` for it), so the file pins `clamav/clamav:1.5.5` — the
  project's current official image, serving clamd on the same port 3310 with
  the same protocol and the same stream limits. Pinning the exact version also
  keeps the engine reproducible (`ClamAV 1.5.5/28196` in the transcript).
- The port is published as `127.0.0.1:3310:3310` instead of `3310:3310`: the
  validator always talks to clamd over loopback, and clamd has no
  authentication of its own, so it must not be reachable from the network.
- The image's bundled `clamdcheck.sh` probes `localhost`, which resolves to
  `::1` inside this container while clamd listens on IPv4 only, so the
  healthcheck probes `127.0.0.1:3310` directly. The daemon, port, limits
  (`100M`) and the client/assertion path are unchanged.

## Acceptance criteria mapping

| # | Acceptance criterion | Evidence |
|---|---|---|
| 1 | Encrypted PDFs, PDFs with JS, macro DOCX, zip bombs, renamed extensions each have a sample and are all rejected (pytest) | `test_encrypted_pdf_rejected`, `test_pdf_with_js_rejected`, `test_macro_docx_rejected`, `test_oversize_archive_docx_rejected`, `test_renamed_exe_as_pdf_rejected`, `test_renamed_jpg_as_pdf_rejected` + additional samples (`test_external_ole_docx_rejected`, `test_too_many_pages_pdf_rejected`, `test_oversize_image_rejected`, `test_empty_file_rejected`, `test_truncated_pdf_rejected`); 15 samples in `samples/` (inventory in README) plus the AC4 artefact `samples/sanitized_photo.jpg` |
| 2 | EICAR test file recognized and rejected by ClamAV **in a docker-compose environment** | ClamAV runs as the `clamd` service from this repo's `docker-compose.yml`; `test_eicar_rejected_by_real_clamav` scans `samples/eicar.txt` through that daemon and gets `('FOUND', 'Eicar-Test-Signature')`, mapped to `scan_positive`. Evidence: `verification/docker_compose_ps.txt` (compose ps, container log, in-container `clamdscan --version`) and `verification/pytest_raw.txt` (engine check + full pytest transcript, exit code 0) |
| 3 | clamd unavailable -> file enters quarantine bin, quarantine state returned | `test_clamd_unavailable_quarantines` (mocked ConnectionError; file physically written to quarantine dir, `error_code=quarantined`, `quarantined=True`), `test_quarantine_audit_log_has_no_content_bytes` |
| 4 | JPG has no EXIF field after storage | `test_jpg_stored_without_exif` (through the public entry; `result.sanitized_bytes` — the payload meant for storage — decodes with zero EXIF tags) + ExifTool before/after output below |

## Docker-compose environment (AC2)

```
$ docker compose ps
NAME                 IMAGE                 COMMAND   SERVICE   CREATED          STATUS                    PORTS
verify1907-clamd-1   clamav/clamav:1.5.5   "/init"   clamd     40 seconds ago   Up 40 seconds (healthy)   127.0.0.1:3310->3310/tcp, 7357/tcp

$ docker compose exec clamd clamdscan --version
ClamAV 1.5.5/28196/Sun Nov 29 06:25:42 2026
```

The container log ends with `socket found, clamd started.`. Full capture
(ps, images, log tail, in-container version, signature database listing):
`verification/docker_compose_ps.txt`.

## Real run (docker-compose environment, engine check + full suite)

```
$ python -c 'import clamd,io; ...'   # engine check against the compose daemon (port 3310)
PING: PONG
VERSION: ClamAV 1.5.5/28196/Sun Nov 29 06:25:42 2026
EICAR SCAN: {'stream': ('FOUND', 'Eicar-Test-Signature')}

$ python -m pytest tests -v
============================= test session starts ==============================
platform linux -- Python 3.12.3, pytest-9.2.0, pluggy-1.7.0 -- /home/ubuntu/verify1907/.venv/bin/python
cachedir: .pytest_cache
rootdir: /home/ubuntu/verify1907
configfile: pytest.ini
collecting ... collected 21 items

tests/test_validator.py::test_encrypted_pdf_rejected PASSED              [  4%]
tests/test_validator.py::test_pdf_with_js_rejected PASSED                [  9%]
tests/test_validator.py::test_macro_docx_rejected PASSED                 [ 14%]
tests/test_validator.py::test_oversize_archive_docx_rejected PASSED      [ 19%]
tests/test_validator.py::test_external_ole_docx_rejected PASSED          [ 23%]
tests/test_validator.py::test_renamed_exe_as_pdf_rejected PASSED         [ 28%]
tests/test_validator.py::test_renamed_jpg_as_pdf_rejected PASSED         [ 33%]
tests/test_validator.py::test_oversize_image_rejected PASSED             [ 38%]
tests/test_validator.py::test_too_many_pages_pdf_rejected PASSED         [ 42%]
tests/test_validator.py::test_empty_file_rejected PASSED                 [ 47%]
tests/test_validator.py::test_truncated_pdf_rejected PASSED              [ 52%]
tests/test_validator.py::test_renamed_zip_as_docx_rejected PASSED        [ 57%]
tests/test_validator.py::test_clean_60p_pdf_passes_content_gates PASSED  [ 61%]
tests/test_validator.py::test_rejection_body_is_unified_shape PASSED     [ 66%]
tests/test_validator.py::test_eicar_rejected_by_real_clamav PASSED       [ 71%]
tests/test_validator.py::test_clean_file_passes_clamav PASSED            [ 76%]
tests/test_validator.py::test_clamd_unavailable_quarantines PASSED       [ 80%]
tests/test_validator.py::test_quarantine_audit_log_has_no_content_bytes PASSED [ 85%]
tests/test_validator.py::test_jpg_stored_without_exif PASSED             [ 90%]
tests/test_validator.py::test_audit_log_only_hash_and_reason PASSED      [ 95%]
tests/test_validator.py::test_object_storage_write_never_happens_on_reject PASSED [100%]

============================== 21 passed in 1.38s ==============================

EXIT CODE: 0
captured: 2026-12-01T04:50:24Z
```

`verification/pytest_raw.txt` is the complete transcript of that run:
environment header, `docker compose ps`, in-container `clamdscan --version`,
the engine check, the full `pytest -v` output and the exit code.

## Negative control — the AC2 tests really talk to the compose daemon

With the container stopped, both clamd-dependent tests skip; with it running,
they pass. Same command, only the container state differs:

```
$ docker compose stop clamd
 Container verify1907-clamd-1  Stopped

$ docker compose ps
NAME      IMAGE     COMMAND   SERVICE   CREATED   STATUS    PORTS

$ python -m pytest tests -v -k "eicar or clean_file_passes_clamav"
tests/test_validator.py::test_eicar_rejected_by_real_clamav SKIPPED      [ 50%]
tests/test_validator.py::test_clean_file_passes_clamav SKIPPED (clam...) [100%]
====================== 2 skipped, 19 deselected in 0.04s =======================
```

Full capture: `verification/pytest_negative_control.txt`.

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
(the payload the validator hands to object storage): 821 bytes, sha256
`072f09e8c39fcdb1d828519ddeb3a0b811c7dc80e8e9e41b62e247462bb1b491`. That hash
was re-derived in the docker-compose run above (pypdf 7.2.0 / Pillow 13.0.0 on
Linux) and matches the committed artefact, so the EXIF evidence and the tested
code agree. `test_jpg_stored_without_exif` asserts the same property on the
in-memory bytes through the public entry point.

## Reproduce

```bash
pip install -r requirements.txt
docker compose up -d          # starts the clamd service on port 3310
docker compose ps             # wait for "healthy"
python -m pytest tests -v     # 21 tests
```
