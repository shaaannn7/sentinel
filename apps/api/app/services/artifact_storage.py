"""Safe file upload and artifact storage abstraction."""

import hashlib
import os
import re
import shutil
import uuid
from abc import ABC, abstractmethod
from typing import Any, Tuple
from fastapi import HTTPException

from app.core.config import settings


class ArtifactStorage(ABC):
    """Abstract interface for artifact storage."""

    @abstractmethod
    def store(self, filename: str, content: bytes, tenant_id: str | None = None) -> Tuple[str, str, int]:
        """Store content and return (stored_file_path, sha256, size_bytes)."""
        pass


class LocalArtifactStorage(ArtifactStorage):
    """Local disk artifact storage implementation with security validation."""

    def __init__(self, upload_dir: str = settings.UPLOAD_DIR, max_upload_size: int | None = None):
        self.upload_dir = os.path.abspath(upload_dir)
        self.max_upload_size = max_upload_size if max_upload_size is not None else settings.MAX_UPLOAD_SIZE
        os.makedirs(self.upload_dir, exist_ok=True)

    def sanitize_filename(self, filename: str) -> str:
        """Sanitize raw filename to prevent path traversal and shell injection."""
        base = os.path.basename(filename)
        # Remove any non-alphanumeric except dots, dashes, underscores
        clean = re.sub(r"[^a-zA-Z0-9.\-_]", "_", base)
        if not clean or clean.startswith("."):
            clean = "artifact.eml"
        return clean

    @staticmethod
    def _sanitize_tenant_segment(tenant_id: str) -> str:
        cleaned = re.sub(r"[^a-zA-Z0-9.\-_]", "_", tenant_id.strip())
        if not cleaned or cleaned in {".", ".."}:
            raise HTTPException(status_code=400, detail="Invalid tenant storage identifier")
        return cleaned

    def store(self, filename: str, content: bytes, tenant_id: str | None = None) -> Tuple[str, str, int]:
        """Validate, hash, and safely store file content (optionally partitioned by tenant)."""
        size = len(content)
        if size > self.max_upload_size:
            raise HTTPException(
                status_code=400,
                detail=f"File size {size} exceeds max allowed {self.max_upload_size} bytes",
            )

        safe_name = self.sanitize_filename(filename)
        sha256 = hashlib.sha256(content).hexdigest()
        target_filename = f"{sha256[:16]}_{safe_name}"

        if tenant_id:
            safe_tenant = self._sanitize_tenant_segment(tenant_id)
            target_dir = os.path.abspath(os.path.join(self.upload_dir, "tenants", safe_tenant))
        else:
            target_dir = self.upload_dir

        if os.path.commonpath((target_dir, self.upload_dir)) != self.upload_dir:
            raise HTTPException(status_code=400, detail="Invalid target storage directory")
        os.makedirs(target_dir, exist_ok=True)

        target_path = os.path.abspath(os.path.join(target_dir, target_filename))

        # Security check: Ensure target path remains inside upload_dir (prevent path traversal)
        if os.path.commonpath((target_path, target_dir)) != target_dir:
            raise HTTPException(status_code=400, detail="Invalid target file path")

        with open(target_path, "wb") as f:
            f.write(content)

        return target_path, sha256, size

    def store_ephemeral_staging(self, filename: str, content: bytes, tenant_id: str) -> str:
        """Persist temporary .eml bytes for queued worker parsing without writing to tenant archival dir."""
        size = len(content)
        if size > self.max_upload_size:
            raise HTTPException(
                status_code=400,
                detail=f"File size {size} exceeds max allowed {self.max_upload_size} bytes",
            )
        safe_name = self.sanitize_filename(filename)
        safe_tenant = self._sanitize_tenant_segment(tenant_id)
        staging_root = os.path.abspath(os.path.join(self.upload_dir, ".staging", safe_tenant))
        if os.path.commonpath((staging_root, self.upload_dir)) != self.upload_dir:
            raise HTTPException(status_code=400, detail="Invalid staging storage directory")
        os.makedirs(staging_root, exist_ok=True)
        target_path = os.path.abspath(os.path.join(staging_root, f"{uuid.uuid4().hex}_{safe_name}"))
        if os.path.commonpath((target_path, staging_root)) != staging_root:
            raise HTTPException(status_code=400, detail="Invalid staging file path")
        with open(target_path, "wb") as f:
            f.write(content)
        return target_path

    def delete(self, file_path: str) -> bool:
        """Safely remove a stored artifact inside upload_dir, ignoring external paths."""
        if not file_path:
            return False
        candidate = os.path.abspath(file_path)
        if os.path.commonpath((candidate, self.upload_dir)) != self.upload_dir:
            return False
        if os.path.isfile(candidate):
            os.remove(candidate)
            return True
        return False

    def delete_tenant_dir(self, tenant_id: str) -> bool:
        """Safely remove a tenant-partitioned directory tree inside upload_dir/tenants."""
        if not tenant_id:
            return False
        safe_tenant = self._sanitize_tenant_segment(tenant_id)
        tenants_root = os.path.abspath(os.path.join(self.upload_dir, "tenants"))
        target_dir = os.path.abspath(os.path.join(tenants_root, safe_tenant))
        if target_dir == tenants_root or os.path.commonpath((target_dir, tenants_root)) != tenants_root:
            return False
        if os.path.isdir(target_dir):
            shutil.rmtree(target_dir)
            return True
        return False


def cleanup_stored_artifacts(
    storage_obj: Any,
    file_paths: list[str],
    *,
    tenant_dir_id: str | None = None,
) -> int:
    """Delete stored artifact files best-effort through the configured storage backend."""
    deleted = 0
    delete_fn = getattr(storage_obj, "delete", None)
    if callable(delete_fn):
        for path in file_paths:
            if path and delete_fn(path):
                deleted += 1
    if tenant_dir_id:
        delete_dir_fn = getattr(storage_obj, "delete_tenant_dir", None)
        if callable(delete_dir_fn):
            delete_dir_fn(tenant_dir_id)
    return deleted
