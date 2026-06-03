"""MinIO storage backend for binary files and analysis results.

Configuration via environment variables (all MCPs share the same bucket):
    MINIO_ENDPOINT  — MinIO server address (default: minio:9000)
    MINIO_ACCESS_KEY — access key (default: minioadmin)
    MINIO_SECRET_KEY — secret key (default: minioadmin)
    MINIO_BUCKET     — bucket name (default: vulnmate-mcp)
    MINIO_SECURE     — use HTTPS? (default: false)
"""

from __future__ import annotations

import json
import os
import tempfile
from datetime import timedelta
from pathlib import Path
from typing import Any

from minio import Minio  # type: ignore[import-untyped]
from minio.error import S3Error  # type: ignore[import-untyped]


class MinioBackendError(RuntimeError):
    """Raised when a MinIO operation fails."""

    def __init__(self, message: str, code: str = "MINIO_ERROR"):
        super().__init__(message)
        self.code = code


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


class MinioStorage:
    """High-level MinIO client for binary import/export and result persistence."""

    def __init__(
        self,
        endpoint: str | None = None,
        access_key: str | None = None,
        secret_key: str | None = None,
        bucket: str | None = None,
        secure: bool | None = None,
    ):
        self._endpoint = endpoint or _env("MINIO_ENDPOINT", "minio:9000")
        self._access_key = access_key or _env("MINIO_ACCESS_KEY", "minioadmin")
        self._secret_key = secret_key or _env("MINIO_SECRET_KEY", "minioadmin")
        self._bucket = bucket or _env("MINIO_BUCKET", "vulnmate-mcp")
        if secure is None:
            self._secure = _env("MINIO_SECURE", "false").lower() in ("1", "true", "yes")
        else:
            self._secure = secure
        self._client: Minio | None = None

    # ── lazy client ──────────────────────────────────────────────────

    @property
    def client(self) -> Minio:
        if self._client is None:
            self._client = Minio(
                self._endpoint,
                access_key=self._access_key,
                secret_key=self._secret_key,
                secure=self._secure,
            )
            if not self._client.bucket_exists(self._bucket):
                self._client.make_bucket(self._bucket)
        return self._client

    # ── health ───────────────────────────────────────────────────────

    def check_health(self) -> dict[str, Any]:
        """Verify MinIO connectivity and return bucket info."""
        try:
            exists = self.client.bucket_exists(self._bucket)
            return {
                "success": True,
                "endpoint": self._endpoint,
                "bucket": self._bucket,
                "bucket_exists": exists,
                "secure": self._secure,
            }
        except S3Error as e:
            return {"success": False, "error": str(e), "code": "MINIO_UNREACHABLE"}

    # ── file upload / download ────────────────────────────────────────

    def upload_file(
        self,
        local_path: str,
        object_name: str | None = None,
        content_type: str = "application/octet-stream",
        metadata: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Upload a local file to MinIO. Returns minio_reference on success."""
        src = Path(local_path)
        if not src.exists():
            raise MinioBackendError(f"file not found: {local_path}", code="FILE_NOT_FOUND")
        if not object_name:
            object_name = src.name
        try:
            self.client.fput_object(
                self._bucket,
                object_name,
                str(src.resolve()),
                content_type=content_type,
                metadata=metadata or {},
            )
            return {
                "success": True,
                "object_name": object_name,
                "bucket": self._bucket,
                "size_bytes": src.stat().st_size,
            }
        except S3Error as e:
            raise MinioBackendError(f"upload failed: {e}", code="MINIO_UPLOAD_FAILED") from e

    def download_file(
        self,
        object_name: str,
        local_path: str | None = None,
    ) -> dict[str, Any]:
        """Download an object from MinIO to a local file.

        If local_path is None, saves to a temp file and returns its path.
        """
        dest = Path(local_path) if local_path else Path(tempfile.mktemp(suffix="_" + Path(object_name).name))
        try:
            self.client.fget_object(self._bucket, object_name, str(dest))
            return {
                "success": True,
                "object_name": object_name,
                "bucket": self._bucket,
                "local_path": str(dest.resolve()),
                "size_bytes": dest.stat().st_size,
            }
        except S3Error as e:
            raise MinioBackendError(f"download failed: {e}", code="MINIO_DOWNLOAD_FAILED") from e

    # ── result persistence (JSON) ─────────────────────────────────────

    def upload_result(
        self,
        data: Any,
        object_name: str,
        content_type: str = "application/json",
    ) -> dict[str, Any]:
        """Serialize data as JSON and upload to MinIO. Returns minio_reference."""
        import tempfile

        with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
            json.dump(data, f, indent=2, default=str)
            tmp_path = f.name
        try:
            result = self.upload_file(tmp_path, object_name, content_type=content_type)
            return result
        finally:
            Path(tmp_path).unlink(missing_ok=True)

    def download_result(self, object_name: str) -> dict[str, Any]:
        """Download a JSON object from MinIO and parse it."""
        r = self.download_file(object_name)
        content = json.loads(Path(r["local_path"]).read_text(encoding="utf-8"))
        return {"success": True, "object_name": object_name, "data": content}

    # ── listing ───────────────────────────────────────────────────────

    def list_objects(
        self,
        prefix: str = "",
        recursive: bool = True,
    ) -> dict[str, Any]:
        """List objects in the bucket with optional prefix filter."""
        try:
            objects = list(self.client.list_objects(self._bucket, prefix=prefix, recursive=recursive))
            items = [
                {
                    "object_name": o.object_name,
                    "size_bytes": o.size,
                    "last_modified": o.last_modified.isoformat() if o.last_modified else None,
                    "etag": o.etag,
                }
                for o in objects
            ]
            return {"success": True, "objects": items, "count": len(items), "bucket": self._bucket, "prefix": prefix}
        except S3Error as e:
            raise MinioBackendError(f"list failed: {e}", code="MINIO_LIST_FAILED") from e

    # ── delete ────────────────────────────────────────────────────────

    def delete_object(self, object_name: str) -> dict[str, Any]:
        """Delete an object from the bucket."""
        try:
            self.client.remove_object(self._bucket, object_name)
            return {"success": True, "object_name": object_name, "bucket": self._bucket}
        except S3Error as e:
            raise MinioBackendError(f"delete failed: {e}", code="MINIO_DELETE_FAILED") from e

    # ── presigned URL ─────────────────────────────────────────────────

    def presigned_url(self, object_name: str, expires_sec: int = 3600) -> dict[str, Any]:
        """Generate a presigned GET URL for temporary sharing."""
        try:
            url = self.client.presigned_get_object(
                self._bucket,
                object_name,
                expires=timedelta(seconds=expires_sec),
            )
            return {
                "success": True,
                "object_name": object_name,
                "bucket": self._bucket,
                "url": url,
                "expires_in": expires_sec,
            }
        except S3Error as e:
            raise MinioBackendError(f"presigned_url failed: {e}", code="MINIO_PRESIGN_FAILED") from e

    # ── helpers ───────────────────────────────────────────────────────

    def minio_reference(
        self,
        object_name: str,
        size_bytes: int = 0,
        expires_in: int = 3600,
    ) -> dict[str, Any]:
        """Build a minio_reference structure (as defined in requirements doc)."""
        return {
            "bucket": self._bucket,
            "key": object_name,
            "size_bytes": size_bytes,
            "expires_in": expires_in,
        }
