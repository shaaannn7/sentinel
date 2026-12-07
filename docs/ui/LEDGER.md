# SENTINEL Terminal UI Redesign Ledger

| Work Item | Status | Branch / Commit | Description | Verification |
| --- | --- | --- | --- | --- |
| Stage 0 (`S0`) | `done` | `ui/terminal-redesign` | Read-only audit of `apps/api/cli.py` (`1,741` lines), `apps/api/app/watch.py` (`258` lines), and `apps/api/app/cli.py` (`86` lines); captured 49 before files under `docs/ui/before/`; authored `docs/ui/AUDIT.md` covering print/token/emoji map, Rich markup exposure, stdout/stderr audit, import/cold-start profiling, WCAG AA contrast check (`29/154` failing), banner/layout break analysis, and Section 2 verification. | `pytest -q` baseline (`232 passed in 30.25s`), 20-run cold starts (`--help` `864.5 ms`, `status` `1024.5 ms`, `analyze` `5944.2 ms`), `-X importtime`, contrast audit (`29/154` fail), confirmed `cli.py:673` `MissingStyle` crash on `attachment-risk.eml` & `--export` failure on `Console(record=False)`. |
