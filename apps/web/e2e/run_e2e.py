"""Boot isolated FastAPI + Next.js loopback servers and execute Playwright E2E tests."""

from __future__ import annotations

import http.client
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
API_DIR = REPO_ROOT / "apps" / "api"
WEB_DIR = REPO_ROOT / "apps" / "web"
PY_EXE = os.environ.get("SENTINEL_PYTHON") or sys.executable
NPX_EXE = shutil.which("npx") or "npx"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _wait_http(
    port: int,
    path: str,
    proc: subprocess.Popen[bytes] | None = None,
    log_path: Path | None = None,
    timeout_s: float = 45.0,
) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if proc is not None and proc.poll() is not None:
            out = log_path.read_text("utf-8", errors="replace") if log_path and log_path.exists() else ""
            raise RuntimeError(f"Server exited early ({proc.returncode}) waiting for :{port}{path}:\n{out}")
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=2.0)
            conn.request("GET", path)
            resp = conn.getresponse()
            conn.close()
            if resp.status < 500:
                return
        except Exception:
            time.sleep(0.4)
    out_str = log_path.read_text("utf-8", errors="replace") if log_path and log_path.exists() else ""
    raise RuntimeError(f"Timed out waiting for http://127.0.0.1:{port}{path}\n{out_str}")


def _seed_e2e_db(db_path: Path, upload_dir: Path, threat_mem: Path) -> None:
    seed_code = """
import sys
sys.path.insert(0, '.')
from app.core.config import settings
from app.db.base import Base
from app.db.session import SessionLocal, engine
from app.db.tenant import ensure_default_organization
from app.models.tenant import DEFAULT_TENANT_ID, Membership, User
from app.services.identity import hash_password

Base.metadata.create_all(bind=engine)
with SessionLocal() as db:
    ensure_default_organization(db)
    existing = db.query(User).filter(User.email == 'e2e-owner@sentinel.local').first()
    if existing is None:
        u = User(
            id='usr-e2e-owner',
            email='e2e-owner@sentinel.local',
            display_name='E2E Owner',
            password_hash=hash_password('E2EOwnerPassword!2026'),
            is_active=True,
        )
        db.add(u)
        db.flush()
        db.add(Membership(organization_id=DEFAULT_TENANT_ID, user_id=u.id, role='owner'))
    db.commit()
print('Seeded E2E database successfully')
"""
    env = {
        **os.environ,
        "DATABASE_URL": f"sqlite:///{db_path}",
        "UPLOAD_DIR": str(upload_dir),
        "THREAT_MEMORY_PATH": str(threat_mem),
        "AUTH_ENFORCE": "true",
        "DEMO_MODE": "false",
        "JWT_SECRET": "e2e-test-jwt-secret-minimum-32-chars-ok",
        "REDIS_URL": "",
        "RATE_LIMIT_ENABLED": "false",
    }
    subprocess.run([PY_EXE, "-c", seed_code], cwd=str(API_DIR), env=env, check=True)  # noqa: S603


def main() -> int:
    tmpdir = Path(tempfile.mkdtemp(prefix="sentinel-e2e-"))
    api_port = _free_port()
    web_port = _free_port()
    db_path = tmpdir / "e2e.db"
    upload_dir = tmpdir / "uploads"
    threat_mem = tmpdir / "threat_memory.json"
    upload_dir.mkdir(parents=True, exist_ok=True)

    _seed_e2e_db(db_path, upload_dir, threat_mem)

    api_env = {
        **os.environ,
        "DATABASE_URL": f"sqlite:///{db_path}",
        "UPLOAD_DIR": str(upload_dir),
        "THREAT_MEMORY_PATH": str(threat_mem),
        "AUTH_ENFORCE": "true",
        "DEMO_MODE": "false",
        "APP_HOST": "127.0.0.1",
        "APP_PORT": str(api_port),
        "JWT_SECRET": "e2e-test-jwt-secret-minimum-32-chars-ok",
        "CREDENTIALS_MASTER_KEY": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
        "REDIS_URL": "",
        "RATE_LIMIT_ENABLED": "false",
        "CORS_ORIGINS": f"http://127.0.0.1:{web_port},http://localhost:{web_port}",
    }

    web_env = {
        **os.environ,
        "BACKEND_INTERNAL_URL": f"http://127.0.0.1:{api_port}",
        "NEXT_PUBLIC_API_URL": "",
        "PORT": str(web_port),
        "E2E_BASE_URL": f"http://127.0.0.1:{web_port}",
    }

    api_log_path = tmpdir / "api.log"
    web_log_path = tmpdir / "web.log"
    api_log = api_log_path.open("w+b")
    web_log = web_log_path.open("w+b")

    api_proc = subprocess.Popen(  # noqa: S603
        [PY_EXE, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(api_port)],
        cwd=str(API_DIR),
        env=api_env,
        stdout=api_log,
        stderr=subprocess.STDOUT,
    )
    web_proc = subprocess.Popen(  # noqa: S603
        [NPX_EXE, "next", "start", "-H", "127.0.0.1", "-p", str(web_port)],
        cwd=str(WEB_DIR),
        env=web_env,
        stdout=web_log,
        stderr=subprocess.STDOUT,
    )

    try:
        _wait_http(api_port, "/health", api_proc, api_log_path)
        _wait_http(web_port, "/login", web_proc, web_log_path)
        res = subprocess.run(  # noqa: S603
            [NPX_EXE, "playwright", "test", "--reporter=list", *sys.argv[1:]],
            cwd=str(WEB_DIR),
            env=web_env,
        )
        return res.returncode
    finally:
        for proc in (web_proc, api_proc):
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        for fh in (web_log, api_log):
            try:
                fh.close()
            except Exception:
                pass
        shutil.rmtree(tmpdir, ignore_errors=True)


if __name__ == "__main__":
    raise SystemExit(main())
