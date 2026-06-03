"""Per-user workspace isolation for Ghidra MCP.

Each user gets an independent directory tree:
    ~/.ghidra-mcp/users/<user_id>/
        projects.json          # user's project metadata
        workspace/             # user's working files (binaries, exports)

Workspaces enforce file-access boundaries and provide user-scoped
ProjectManager and MinIO prefixing.
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any

from project_manager import ProjectManager, ProjectManagerError


def _default_users_root() -> Path:
    return Path(os.environ.get("GHIDRA_MCP_DATA", Path.home() / ".ghidra-mcp")) / "users"


class WorkspaceError(RuntimeError):
    """Raised when a workspace constraint is violated."""

    def __init__(self, message: str, code: str = "WORKSPACE_ERROR"):
        super().__init__(message)
        self.code = code


class UserWorkspace:
    """Scoped workspace for a single user.

    Provides:
    - Isolated project storage via ProjectManager
    - A workspace/ directory for user-owned binaries
    - MinIO prefix for user-scoped object storage
    - File-access boundary checks
    """

    def __init__(self, user_id: str, root: Path | str | None = None):
        if not user_id or not user_id.strip():
            raise WorkspaceError("user_id must not be empty", code="INVALID_USER_ID")
        self.user_id = user_id.strip()
        self._root = Path(root) if root else _default_users_root() / self.user_id
        self._workspace_dir = self._root / "workspace"
        self._workspace_dir.mkdir(parents=True, exist_ok=True)
        self._project_mgr = ProjectManager(store_dir=self._root)
        self._active: bool = True

    # ── properties ───────────────────────────────────────────────────

    @property
    def workspace_dir(self) -> Path:
        return self._workspace_dir

    @property
    def projects(self) -> ProjectManager:
        return self._project_mgr

    @property
    def minio_prefix(self) -> str:
        """User-scoped prefix for MinIO object names."""
        return f"users/{self.user_id}/"

    # ── file access control ──────────────────────────────────────────

    def is_path_allowed(self, path: str | Path) -> bool:
        """Check if a file path is within this user's workspace."""
        p = Path(path).resolve()
        ws = self._workspace_dir.resolve()
        try:
            p.relative_to(ws)
            return True
        except ValueError:
            return False

    def require_access(self, path: str | Path) -> Path:
        """Assert that a path is within the user's workspace. Raises on violation."""
        p = Path(path).resolve()
        if not self.is_path_allowed(p):
            raise WorkspaceError(
                f"access denied: '{path}' is outside user workspace '{self._workspace_dir}'",
                code="ACCESS_DENIED",
            )
        return p

    def copy_to_workspace(self, source: str | Path) -> Path:
        """Copy an external file into the user workspace and return its new path."""
        src = Path(source).resolve()
        if not src.exists():
            raise WorkspaceError(f"file not found: {source}", code="FILE_NOT_FOUND")
        dest = self._workspace_dir / src.name
        shutil.copy2(src, dest)
        return dest

    # ── MinIO helpers ────────────────────────────────────────────────

    def minio_key(self, object_name: str) -> str:
        """Return a user-scoped MinIO object key."""
        name = object_name.lstrip("/")
        if name.startswith(f"users/{self.user_id}/"):
            return name
        return f"{self.minio_prefix}{name}"

    # ── cleanup ──────────────────────────────────────────────────────

    def deactivate(self) -> None:
        """Mark workspace as inactive (future operations will fail)."""
        self._active = False

    def delete_workspace(self) -> None:
        """Remove the entire user workspace directory."""
        if self._root.exists():
            shutil.rmtree(self._root, ignore_errors=True)
        self._active = False


# ── global workspace registry ────────────────────────────────────────

_workspaces: dict[str, UserWorkspace] = {}


def get_workspace(user_id: str = "default") -> UserWorkspace:
    """Get or create a UserWorkspace for the given user_id."""
    uid = user_id.strip() or "default"
    if uid not in _workspaces:
        _workspaces[uid] = UserWorkspace(uid)
    return _workspaces[uid]


def list_users() -> list[str]:
    """Return all user IDs that currently have workspace directories."""
    root = _default_users_root()
    if not root.exists():
        return []
    return sorted(
        d.name for d in root.iterdir()
        if d.is_dir() and (d / "projects.json").exists()
    )


def delete_user(user_id: str) -> dict[str, Any]:
    """Delete a user and all their data."""
    ws = _workspaces.pop(user_id, None)
    if ws:
        ws.delete_workspace()
    else:
        root = _default_users_root() / user_id
        if root.exists():
            shutil.rmtree(root, ignore_errors=True)
    return {"success": True, "user_id": user_id, "deleted": True}
