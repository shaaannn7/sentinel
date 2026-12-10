# Non-UI & Presentation-Boundary Findings

Recorded during the SENTINEL terminal UI redesign (`ui/terminal-redesign`):

1. **Missing `organizations.allow_third_party_ai` column migration in pre-existing SQLite DBs:**
   - **Location:** [`apps/api/app/db/session.py`](../../apps/api/app/db/session.py) (`ensure_local_schema_for_engine`)
   - **Behavior:** Local SQLite DBs created before `allow_third_party_ai` was added failed on startup `INSERT OR IGNORE INTO organizations (..., allow_third_party_ai, ...)` with `sqlite3.OperationalError: table organizations has no column named allow_third_party_ai`.
   - **Resolution:** Added an `ALTER TABLE organizations ADD COLUMN allow_third_party_ai BOOLEAN NOT NULL DEFAULT 0` guard in `ensure_local_schema_for_engine` before inserting the default organization row (`2bd8ade`).
2. **Presentation-layer stage callback hook:**
   - **Location:** [`apps/api/app/services/analysis/orchestrator.py`](../../apps/api/app/services/analysis/orchestrator.py) (`run`, `create_investigation_records`)
   - **Change:** Added optional `progress_callback: Callable[[str, str, dict], None] | None = None` (default `None`, no-op for API/workers/tests) so the CLI displays real analysis stage progress on `stderr` without fake timers.
3. **`skops` and `hypothesis` optional in system Python vs `requirements.lock`:**
   - When invoking `./sentinel` outside a virtualenv where `skops` is not installed, deterministic analysis completes accurately and logs `brain.ensemble: ML signal failed — No module named 'skops'` as an advisory layer fallback. Installing `apps/api/requirements.lock` enables ML/explainer features (`sentinel doctor` flags missing optional packages cleanly).
