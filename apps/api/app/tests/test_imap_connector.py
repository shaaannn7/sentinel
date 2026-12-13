"""Regression tests for P5-04: Generic TLS IMAP connector, pooling, IDLE, UID cursor, and auth errors."""

from __future__ import annotations

import base64
from contextlib import contextmanager, suppress
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.auth import generate_api_key
from app.core.config import settings
from app.db.base import Base
from app.db.session import get_db
from app.main import app
from app.models.api_key import ApiKeyRecord
from app.models.investigation import Investigation
from app.models.tenant import Organization
from app.services.artifact_storage import LocalArtifactStorage
from app.services.connectors.imap import clear_imap_pool
from app.services.worker_tasks import run_connector_sync_job, set_worker_session_factory


def _make_test_db():
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, autocommit=False, autoflush=False)


def _sample_eml(marker: str) -> bytes:
    msg = EmailMessage()
    msg["From"] = "notice@paypa1-example.test"
    msg["To"] = "soc@imap.example"
    msg["Subject"] = f"IMAP Phish Alert {marker}"
    msg["Message-ID"] = f"<{marker}@paypa1-example.test>"
    msg["Authentication-Results"] = "mx.imap.example; spf=fail dkim=fail dmarc=fail"
    msg.set_content(f"Verify password urgently: https://paypa1-example.test/login?u={marker}")
    return msg.as_bytes()


def _generate_self_signed_tls(tmp_path: Path) -> tuple[str, str, str]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=2))
        .add_extension(
            x509.SubjectAlternativeName([
                x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                x509.DNSName("localhost"),
            ]),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_file = tmp_path / "imap-cert.pem"
    key_file = tmp_path / "imap-key.pem"
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    cert_file.write_bytes(cert_pem)
    key_file.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    return str(cert_file), str(key_file), cert_pem.decode("utf-8")


@contextmanager
def _fake_tls_imap_server(tmp_path: Path):
    """Minimal real TLSv1.2+ IMAP4_SSL server supporting EXAMINE, UID SEARCH/FETCH BODY.PEEK[], IDLE, NOOP."""
    cert_path, key_path, cert_pem = _generate_self_signed_tls(tmp_path)
    state: dict = {
        "connections": 0,
        "commands": [],
        "uids": {
            10: _sample_eml("imap-uid-10"),
        },
        "expected_user": "phish@imap.example",
        "expected_pass": "imap-app-secret-7777",
    }

    srv_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv_ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    srv_ctx.load_cert_chain(certfile=cert_path, keyfile=key_path)

    raw_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    raw_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    raw_sock.bind(("127.0.0.1", 0))
    raw_sock.listen(16)
    port = raw_sock.getsockname()[1]
    stop_event = threading.Event()

    def _handle_client(conn_sock: socket.socket) -> None:
        try:
            tls_sock = srv_ctx.wrap_socket(conn_sock, server_side=True)
        except Exception:
            conn_sock.close()
            return
        state["connections"] += 1
        authed = False
        idle_tag: str | None = None
        try:
            tls_sock.settimeout(5.0)
            tls_sock.sendall(b"* OK [CAPABILITY IMAP4rev1 IDLE AUTH=PLAIN] Fake TLS IMAP Ready\r\n")
            buf = b""
            while not stop_event.is_set():
                while b"\r\n" not in buf:
                    chunk = tls_sock.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                line_bytes, buf = buf.split(b"\r\n", 1)
                line = line_bytes.decode("utf-8", errors="replace").strip()
                if not line:
                    continue

                if idle_tag is not None:
                    if line.upper() == "DONE":
                        tls_sock.sendall(f"{idle_tag} OK IDLE terminated\r\n".encode("ascii"))
                        idle_tag = None
                    continue

                parts = line.split(" ", 2)
                tag = parts[0]
                cmd = parts[1].upper() if len(parts) > 1 else ""
                arg = parts[2] if len(parts) > 2 else ""
                state["commands"].append(cmd)

                if cmd == "CAPABILITY":
                    tls_sock.sendall(b"* CAPABILITY IMAP4rev1 IDLE\r\n")
                    tls_sock.sendall(f"{tag} OK CAPABILITY completed\r\n".encode("ascii"))
                elif cmd == "LOGIN":
                    tokens = arg.replace('"', "").split(" ", 1)
                    u = tokens[0] if tokens else ""
                    p = tokens[1] if len(tokens) > 1 else ""
                    if u == state["expected_user"] and p == state["expected_pass"]:
                        authed = True
                        tls_sock.sendall(f"{tag} OK LOGIN completed\r\n".encode("ascii"))
                    else:
                        tls_sock.sendall(f"{tag} NO [AUTHENTICATIONFAILED] Invalid credentials\r\n".encode("ascii"))
                elif cmd == "NOOP":
                    tls_sock.sendall(f"{tag} OK NOOP completed\r\n".encode("ascii"))
                elif cmd == "LOGOUT":
                    tls_sock.sendall(b"* BYE Logging out\r\n")
                    tls_sock.sendall(f"{tag} OK LOGOUT completed\r\n".encode("ascii"))
                    return
                elif not authed:
                    tls_sock.sendall(f"{tag} NO Not authenticated\r\n".encode("ascii"))
                elif cmd == "EXAMINE" or cmd == "SELECT":
                    cnt = len(state["uids"])
                    tls_sock.sendall(f"* {cnt} EXISTS\r\n* 0 RECENT\r\n{tag} OK [READ-ONLY] EXAMINE completed\r\n".encode("ascii"))
                elif cmd == "IDLE":
                    idle_tag = tag
                    tls_sock.sendall(b"+ idling\r\n")
                elif cmd == "UID":
                    sub_parts = arg.split(" ")
                    sub_cmd = sub_parts[0].upper() if sub_parts else ""
                    if sub_cmd == "SEARCH":
                        uid_list = " ".join(str(u) for u in sorted(state["uids"]))
                        tls_sock.sendall(f"* SEARCH {uid_list}\r\n{tag} OK SEARCH completed\r\n".encode("ascii"))
                    elif sub_cmd == "FETCH":
                        uid_val = int(sub_parts[1])
                        eml = state["uids"].get(uid_val)
                        if eml is None:
                            tls_sock.sendall(f"{tag} NO No such UID\r\n".encode("ascii"))
                        else:
                            hdr = f"* {uid_val} FETCH (UID {uid_val} BODY[] {{{len(eml)}}}\r\n".encode("ascii")
                            tls_sock.sendall(hdr + eml + b"\r\n)\r\n" + f"{tag} OK FETCH completed\r\n".encode("ascii"))
                    else:
                        tls_sock.sendall(f"{tag} BAD Unsupported UID subcommand\r\n".encode("ascii"))
                else:
                    tls_sock.sendall(f"{tag} BAD Unsupported command\r\n".encode("ascii"))
        except Exception as exc:
            _ = exc
        finally:
            with suppress(Exception):
                tls_sock.close()

    def _accept_loop() -> None:
        raw_sock.settimeout(0.2)
        while not stop_event.is_set():
            try:
                client_sock, _ = raw_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break
            threading.Thread(target=_handle_client, args=(client_sock,), daemon=True).start()

    accept_thread = threading.Thread(target=_accept_loop, daemon=True)
    accept_thread.start()
    try:
        yield port, cert_pem, state
    finally:
        stop_event.set()
        raw_sock.close()
        accept_thread.join(timeout=2.0)


def test_imap_tls_required_pooling_idle_uid_sync_and_auth_errors(monkeypatch, tmp_path: Path):
    """5d IMAP enforces TLS, pools connections, supports IDLE/UID PEEK, and surfaces clear auth errors."""
    clear_imap_pool()
    engine, Session = _make_test_db()
    app.dependency_overrides[get_db] = lambda: Session()
    set_worker_session_factory(Session)
    master_key = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii")

    monkeypatch.setattr("app.main.engine", engine)
    monkeypatch.setattr("app.main.storage", LocalArtifactStorage(str(tmp_path)))
    monkeypatch.setattr(settings, "DEMO_MODE", False)
    monkeypatch.setattr(settings, "AUTH_ENFORCE", True)
    monkeypatch.setattr(settings, "ADMIN_API_KEY", "")
    monkeypatch.setattr(settings, "ANALYST_API_KEY", "")
    monkeypatch.setattr(settings, "VIEWER_API_KEY", "")
    monkeypatch.setattr(settings, "API_AUTH_KEY", "")
    monkeypatch.setattr(settings, "REDIS_URL", "")
    monkeypatch.setattr(settings, "JOB_QUEUE_MODE", "inline")
    monkeypatch.setattr(settings, "STORE_RAW_EMAIL", True)
    monkeypatch.setattr(settings, "RATE_LIMIT_ENABLED", False)
    monkeypatch.setattr(settings, "CONNECTORS_ENABLED", True)
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY", master_key)
    monkeypatch.setattr(settings, "CREDENTIALS_MASTER_KEY_PREVIOUS", "")
    monkeypatch.setattr(settings, "CONNECTOR_ALLOW_INSECURE_LOCAL_HTTP", True)

    with Session() as db:
        db.add(Organization(id="org-imap", slug="imaporg", name="IMAP Org", is_active=True))
        db.flush()
        raw_key, pfx, h = generate_api_key()
        db.add(ApiKeyRecord(tenant_id="org-imap", name="imap-admin", role="admin", key_prefix=pfx, key_hash=h, is_active=True))
        db.commit()

    try:
        with _fake_tls_imap_server(tmp_path) as (port, cert_pem, srv_state):
            with TestClient(app) as client:
                # 1) Plaintext IMAP explicitly refused
                no_tls = client.post(
                    "/api/v1/connectors",
                    json={
                        "name": "Insecure IMAP",
                        "connector_type": "imap",
                        "config": {"host": "127.0.0.1", "port": 143, "use_tls": False},
                        "credentials": {"username": "phish@imap.example", "password": "secret"},
                    },
                    headers={"X-API-Key": raw_key},
                )
                assert no_tls.status_code == 400

                # 2) Valid TLS connector with invalid password -> clear sanitized ImapAuthError (no password leak)
                bad_auth_conn = client.post(
                    "/api/v1/connectors",
                    json={
                        "name": "Bad Pass IMAP",
                        "connector_type": "imap",
                        "config": {
                            "host": "127.0.0.1",
                            "port": port,
                            "use_tls": True,
                            "folder": "INBOX",
                            "tls_ca_pem": cert_pem,
                        },
                        "credentials": {
                            "username": "phish@imap.example",
                            "password": "wrong-super-secret-password-999",
                        },
                    },
                    headers={"X-API-Key": raw_key},
                )
                assert bad_auth_conn.status_code == 201
                bad_id = bad_auth_conn.json()["id"]
                bad_test = client.post(f"/api/v1/connectors/{bad_id}/test", headers={"X-API-Key": raw_key})
                assert bad_test.status_code == 200
                assert bad_test.json()["ok"] is False
                assert "ImapAuthError" in bad_test.json()["detail"]
                assert "wrong-super-secret-password-999" not in bad_test.text

                # 3) Valid TLS IMAP connector -> test, IDLE/UID sync, pool reuse, worker sync job
                good_conn = client.post(
                    "/api/v1/connectors",
                    json={
                        "name": "Good TLS IMAP",
                        "connector_type": "imap",
                        "config": {
                            "host": "127.0.0.1",
                            "port": port,
                            "use_tls": True,
                            "folder": "INBOX",
                            "idle_wait_seconds": 0.1,
                            "tls_ca_pem": cert_pem,
                        },
                        "credentials": {
                            "username": "phish@imap.example",
                            "password": "imap-app-secret-7777",
                        },
                    },
                    headers={"X-API-Key": raw_key},
                )
                assert good_conn.status_code == 201
                good_id = good_conn.json()["id"]

                t_ok = client.post(f"/api/v1/connectors/{good_id}/test", headers={"X-API-Key": raw_key})
                assert t_ok.status_code == 200
                assert t_ok.json()["ok"] is True

                sync1 = client.post(f"/api/v1/connectors/{good_id}/sync", headers={"X-API-Key": raw_key})
                assert sync1.status_code == 200, sync1.text
                assert sync1.json()["ingested"] == 1
                assert sync1.json()["sync_cursor"] == "10"
                conns_before_second_sync = srv_state["connections"]

                # Second arrival UID 11 processed cleanly via pooled TLS connection & worker sync helper
                srv_state["uids"][11] = _sample_eml("imap-uid-11")
                worker_res = run_connector_sync_job(connector_id=good_id, tenant_id="org-imap", request_id="req-wrk-imap")
                assert worker_res["status"] == "completed"
                assert worker_res["ingested"] == 1
                assert srv_state["connections"] == conns_before_second_sync  # pooled TLS connection reused!
                assert "IDLE" in srv_state["commands"]
                assert "EXAMINE" in srv_state["commands"]
                assert not any(c in ("STORE", "EXPUNGE", "DELETE") for c in srv_state["commands"])

        with Session() as db:
            assert db.query(Investigation).filter(Investigation.tenant_id == "org-imap").count() == 2
    finally:
        clear_imap_pool()
        set_worker_session_factory(None)
        app.dependency_overrides.clear()
        engine.dispose()


def test_imap_idle_probe_does_not_mutate_socket_timeout_or_poison_buffered_reader(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """IDLE probe must use select() so Python 3.12 SocketIO never sees a read TimeoutError."""
    from typing import Any
    from app.services.connectors.imap import _run_idle_probe

    timeout_calls: list[float] = []
    sent: list[bytes] = []

    class _FakeSock:
        def fileno(self) -> int:
            return 0

        def pending(self) -> int:
            return 0

        def settimeout(self, val: float) -> None:
            timeout_calls.append(val)

    class _FakeClient:
        def __init__(self) -> None:
            self.sock = _FakeSock()
            self._lines = iter([b"+ idling\r\n", b"* 1 EXISTS\r\n", b"TAG1 OK IDLE terminated\r\n"])

        def _new_tag(self) -> bytes:
            return b"TAG1"

        def send(self, data: bytes) -> None:
            sent.append(data)

        def readline(self) -> bytes:
            return next(self._lines, b"")

    import app.services.connectors.imap as imap_mod

    fake_client: Any = _FakeClient()
    monkeypatch.setattr(imap_mod.select, "select", lambda r, w, x, t: ([], [], []))
    _run_idle_probe(fake_client, 0.25)

    assert timeout_calls == []
    assert sent == [b"TAG1 IDLE\r\n", b"DONE\r\n"]
    assert next(fake_client._lines, b"EOF") == b"EOF"
