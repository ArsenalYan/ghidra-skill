"""Project lifecycle management for Ghidra binary analysis.

Tracks project state across the full lifecycle:
    created → importing → analyzing → ready → deleted
                                 ↘ error

Storage: JSON file at ~/.ghidra-mcp/projects.json (configurable via env var).
"""

from __future__ import annotations

import json
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class ProjectManagerError(RuntimeError):
    """Raised when a project operation fails."""

    def __init__(self, message: str, code: str = "PROJECT_ERROR"):
        super().__init__(message)
        self.code = code


_VALID_STATUSES = frozenset({
    "created", "importing", "analyzing", "ready", "error", "deleted",
})

_VALID_TRANSITIONS: dict[str, set[str]] = {
    "created":    {"importing", "deleted", "error"},
    "importing":  {"analyzing", "ready", "error", "deleted"},
    "analyzing":  {"ready", "error", "deleted"},
    "ready":      {"analyzing", "error", "deleted"},
    "error":      {"importing", "deleted"},
    "deleted":    set(),
}


def _default_store() -> Path:
    return Path(os.environ.get("GHIDRA_MCP_DATA", Path.home() / ".ghidra-mcp"))


class ProjectManager:
    """Manages Ghidra analysis project lifecycle with persistence."""

    def __init__(self, store_dir: Path | str | None = None):
        self._dir = Path(store_dir) if store_dir else _default_store()
        self._dir.mkdir(parents=True, exist_ok=True)
        self._store = self._dir / "projects.json"
        self._lock = threading.Lock()
        self._projects: dict[str, dict[str, Any]] = {}
        self._load()

    # ── persistence ──────────────────────────────────────────────────

    def _load(self) -> None:
        if self._store.exists():
            try:
                self._projects = json.loads(self._store.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                self._projects = {}

    def _save(self) -> None:
        self._store.write_text(json.dumps(self._projects, indent=2, default=str), encoding="utf-8")

    # ── state machine ─────────────────────────────────────────────────

    @staticmethod
    def _validate_transition(current: str | None, next_status: str) -> None:
        if next_status not in _VALID_STATUSES:
            raise ProjectManagerError(
                f"invalid status: {next_status}", code="INVALID_STATUS"
            )
        if current is not None:
            allowed = _VALID_TRANSITIONS.get(current, set())
            if next_status not in allowed:
                raise ProjectManagerError(
                    f"cannot transition from '{current}' to '{next_status}'",
                    code="INVALID_TRANSITION",
                )

    # ── public API ────────────────────────────────────────────────────

    def create_project(self, name: str, binary_path: str = "") -> dict[str, Any]:
        """Create a new analysis project. Status: created."""
        with self._lock:
            if name in self._projects:
                existing = self._projects[name]
                if existing.get("status") != "deleted":
                    raise ProjectManagerError(
                        f"project already exists: {name}", code="PROJECT_EXISTS"
                    )
            now = datetime.now(timezone.utc).isoformat()
            entry = {
                "name": name,
                "binary_path": binary_path,
                "status": "created",
                "created_at": now,
                "updated_at": now,
                "architecture": "",
                "entry_point": "",
                "image_base": "",
                "function_count": 0,
                "error_message": "",
            }
            self._projects[name] = entry
            self._save()
            return {"success": True, "project": dict(entry)}

    def delete_project(self, name: str) -> dict[str, Any]:
        """Delete a project. Status → deleted. Also removes associated Ghidra data."""
        with self._lock:
            if name not in self._projects:
                raise ProjectManagerError(f"project not found: {name}", code="PROJECT_NOT_FOUND")
            entry = self._projects[name]
            if entry["status"] == "deleted":
                raise ProjectManagerError(
                    f"project already deleted: {name}", code="ALREADY_DELETED"
                )
            self._validate_transition(entry["status"], "deleted")
            # Clean up Ghidra project directory
            ghidra_dir = Path(entry["binary_path"] + ".ghidra") if entry.get("binary_path") else None
            if ghidra_dir and ghidra_dir.exists():
                import shutil
                shutil.rmtree(ghidra_dir, ignore_errors=True)
            entry["status"] = "deleted"
            entry["updated_at"] = datetime.now(timezone.utc).isoformat()
            self._save()
            return {"success": True, "project": dict(entry)}

    def list_projects(self, include_deleted: bool = False) -> dict[str, Any]:
        """List all projects."""
        with self._lock:
            projects = [
                dict(p) for p in self._projects.values()
                if include_deleted or p.get("status") != "deleted"
            ]
            projects.sort(key=lambda p: p.get("created_at", ""), reverse=True)
            return {"success": True, "projects": projects, "count": len(projects)}

    def get_project_info(self, name: str) -> dict[str, Any]:
        """Get detailed info for a single project."""
        with self._lock:
            if name not in self._projects:
                raise ProjectManagerError(f"project not found: {name}", code="PROJECT_NOT_FOUND")
            return {"success": True, "project": dict(self._projects[name])}

    def update_status(
        self,
        name: str,
        status: str,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Advance the project state machine."""
        with self._lock:
            if name not in self._projects:
                raise ProjectManagerError(f"project not found: {name}", code="PROJECT_NOT_FOUND")
            entry = self._projects[name]
            current = entry.get("status")
            self._validate_transition(current, status)
            entry["status"] = status
            entry["updated_at"] = datetime.now(timezone.utc).isoformat()
            if metadata:
                for key in ("architecture", "entry_point", "image_base", "function_count", "error_message"):
                    if key in metadata:
                        entry[key] = metadata[key]
            self._save()
            return {"success": True, "project": dict(entry)}
