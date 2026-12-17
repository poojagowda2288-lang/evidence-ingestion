# Corporate Espionage Forensic System — Checkpoint 1
## Module: Evidence Ingestion & Integrity Layer

A modular, beginner-friendly **Python + FastAPI** backend for **EXCEPTIONS 2026 – Branch Wars: Code Edition**.  
This module handles forensic evidence intake, SHA-256 integrity hashing, read-only raw evidence preservation, JSON manifest auditing, and normalization of `.eml`, `.csv`, and `.json` files into unified `Event` objects.

---

## Folder Structure

```text
backend/
  app/
    __init__.py
    main.py                 # FastAPI app, health check, Swagger UI
    api/
      __init__.py
      ingest.py             # REST API endpoints (/api/ingest/*)
    ingest/
      __init__.py
      hasher.py             # Chunked SHA-256 hashing & verification
      storage.py            # Read-only raw storage & traversal guards
      schema.py             # Unified Pydantic Event schema (ISO 8601)
      email_parser.py       # Safe .eml parser (no attachment execution)
      auth_parser.py        # CSV & JSON authentication log parser
      parser.py             # Central format router & malformed-row isolation
      manifest.py           # JSON evidence manifest & separate EventStore
      service.py            # 11-step IngestionService orchestrator
  tests/
    test_hasher.py
    test_storage.py
    test_parser.py
    test_ingest.py
  evidence/                 # Raw preserved evidence files (read-only)
  examples/                 # Sample .eml, .csv, and .json test files
  requirements.txt
  README.md
```

---

## Security & Forensic Design Notes

- **Original Bytes Preserved**: Uploaded files are hashed in 64 KiB chunks and stored byte-for-byte without modification.
- **No Overwrites / Safe Duplicates**: Every upload receives a unique `evidence_id` and timestamped unique filename (`YYYYMMDDTHHMMSSZ_<id>_<name>`) opened with exclusive creation mode (`"xb"`). Duplicate uploads are preserved independently.
- **Path Traversal Prevention**: Filenames containing `/`, `\`, `..`, null bytes, hidden dot prefixes, drive colons, or reserved OS names are rejected, and all storage paths are confinement-checked.
- **Never Executes Uploaded Content**: `.eml` attachments, HTML bodies, CSV cells, and JSON values are read strictly as inert data.
- **Separation of Concerns**: Raw evidence stays inside `backend/evidence/`, chain-of-custody metadata lives in `backend/evidence_manifest.json`, and normalized events live in `backend/parsed_events.json`.
- **Important Note on Read-Only Permissions**: Applying filesystem read-only permissions (`chmod 0o444`) reduces accidental edits or overwrites, **but it is NOT equivalent to true forensic immutability**. An OS administrator, file owner changing permissions, or direct disk access can still alter files. Production forensic systems pair this layer with WORM storage, append-only object locks, or cryptographic signing.

---

## Installation Commands

Make sure **Python 3.11+** is installed.

### Linux / macOS
```bash
cd backend
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### Windows (PowerShell)
```powershell
cd backend
py -3.11 -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

*(If PowerShell blocks script activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` first, or use Command Prompt: `venv\Scripts\activate.bat`.)*

---

## Running the Backend Server

### Linux / macOS
```bash
cd backend
uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

### Windows (PowerShell / CMD)
```powershell
cd backend
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
```

Once running, open:
- **Swagger UI**: `http://127.0.0.1:8000/docs`
- **ReDoc**: `http://127.0.0.1:8000/redoc`
- **Health Check**: `http://127.0.0.1:8000/health`

---

## API Testing Using Swagger UI (`/docs`)

1. Open `http://127.0.0.1:8000/docs` in your browser.
2. **Health Check**: Expand `GET /health` -> **Try it out** -> **Execute**. Confirm `200 OK`.
3. **Upload Evidence**:
   - Expand `POST /api/ingest/upload` -> **Try it out**.
   - Choose `backend/examples/suspicious_email.eml` (or `auth_logs.csv` / `auth_logs.json`).
   - Click **Execute**. You will receive `201 Created` with the `evidence_id`, `sha256_hash`, `integrity_status: "verified"`, and normalized `events`.
4. **List All Evidence**: Expand `GET /api/ingest/evidence` -> **Execute**.
5. **Inspect Single Evidence Item**: Copy the `evidence_id` from step 3 into `GET /api/ingest/evidence/{evidence_id}` -> **Execute**.
6. **Verify Integrity**: Paste `evidence_id` into `GET /api/ingest/verify/{evidence_id}` -> **Execute**. Confirm `"verified": true` and `"integrity_status": "verified"`.
7. **Retrieve Normalized Events**: Expand `GET /api/ingest/events` (optionally filter by `evidence_id` or `source_type`) -> **Execute**.

---

## Running Pytest Tests

All tests use isolated temporary directories (`tmp_path`) and never modify real files in `backend/evidence/`.

### Linux / macOS & Windows
```bash
cd backend
python -m pytest -v
```

---

## Future Team Integration Interfaces

Downstream modules (Detection & Scoring Engine, Suspicious Email Rules, Unauthorized Access Rules, ML/DL Anomaly Detection, Timeline & Suspect Correlator, and React Dashboard) can consume:
- `GET /api/ingest/events` for normalized `Event` JSON records (`event_id`, `timestamp`, `actor_user`, `actor_ip`, `source_type`, `target_resource`, `action`, `payload`, `risk_flags`, `evidence_id`).
- `GET /api/ingest/verify/{evidence_id}` to confirm chain-of-custody integrity before running investigations.
