#!/usr/bin/env python3
"""Ghidra MCP Server — exposes Ghidra binary analysis tools via MCP protocol.

Usage:
    python server.py
    python server.py --transport tcp --host 127.0.0.1 --port 9876
"""

from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path
from typing import Any

from backend import BackendError, GhidraBackend
from minio_storage import MinioBackendError, MinioStorage
from project_manager import ProjectManager, ProjectManagerError
from workspace import UserWorkspace, WorkspaceError, get_workspace, list_users, delete_user


def _resolve_paths(
    ghidra_install: str | None = None,
    java_home: str | None = None,
) -> tuple[str, str]:
    script_dir = Path(__file__).resolve().parent
    gi = ghidra_install or os.environ.get("GHIDRA_INSTALL_DIR")
    if not gi:
        default_gi = script_dir / "ghidra_11.4_PUBLIC"
        if default_gi.exists():
            gi = str(default_gi)
    if not gi:
        raise BackendError(
            "GHIDRA_INSTALL_DIR not set. Set the env var, pass --ghidra-install-dir, "
            "or copy/link ghidra_11.4_PUBLIC into the skill directory."
        )
    jh = java_home or os.environ.get("JAVA_HOME")
    if not jh:
        default_jh = script_dir / "jdk-21.0.7"
        if default_jh.exists():
            jh = str(default_jh)
    if not jh:
        raise BackendError(
            "JAVA_HOME not set. Set the env var, pass --java-home, "
            "or copy/link jdk-21.0.7 into the skill directory."
        )
    jh_bin = os.path.join(jh, "bin")
    if os.path.isdir(jh_bin):
        os.environ["PATH"] = os.environ.get("PATH", "") + os.pathsep + jh_bin
    return (gi, jh)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Ghidra MCP Server")
    p.add_argument("--transport", choices=["stdio", "tcp"], default="stdio")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=9876)
    p.add_argument("--ghidra-install-dir", help="Path to Ghidra installation")
    p.add_argument("--java-home", help="Path to JDK installation")
    return p


def create_app(
    backend: GhidraBackend,
    minio_storage: MinioStorage | None = None,
    project_mgr: ProjectManager | None = None,
) -> Any:
    from mcp.server.fastmcp import FastMCP

    mcp = FastMCP(
        "ghidra-mcp",
        instructions="Ghidra binary analysis MCP server. Import a binary first, then use tools to analyze it.",
    )

    if minio_storage is None:
        minio_storage = MinioStorage()
    if project_mgr is None:
        project_mgr = ProjectManager()

    def _call(fn, *args: Any, **kwargs: Any) -> dict[str, Any]:
        """Wrap a backend call with timing and unified response format."""
        start = time.perf_counter()
        try:
            result = fn(*args, **kwargs)
            elapsed = round((time.perf_counter() - start) * 1000)
            if isinstance(result, dict) and result.get("success"):
                data = {k: v for k, v in result.items() if k != "success"}
                return {"success": True, "data": data, "metadata": {"execution_time_ms": elapsed}}
            return result
        except (BackendError, MinioBackendError, ProjectManagerError, WorkspaceError) as e:
            elapsed = round((time.perf_counter() - start) * 1000)
            return {
                "success": False,
                "error": {"code": e.code, "message": str(e), "details": {}},
                "metadata": {"execution_time_ms": elapsed},
            }

    # ── health ───────────────────────────────────────────────────

    @mcp.tool()
    def health_ping() -> dict[str, Any]:
        """Confirm that the server is reachable and responding."""
        return {"success": True, "data": {"status": "ok"}, "metadata": {"execution_time_ms": 0}}

    # ── import ──────────────────────────────────────────────────

    @mcp.tool()
    def import_binary(path: str, language: str = "", program_name: str = "",
                      project_name: str = "", user_id: str = "default") -> dict[str, Any]:
        """Import a binary file into Ghidra for analysis. Supports ELF, PE, Mach-O, RAW, DEX, JAR.

        Args:
            path: Absolute path to the binary file
            language: Optional processor architecture (e.g. "x86:64:default")
            program_name: Optional program name override
            project_name: Optional project name — updates project status during import
            user_id: User ID for workspace isolation (default "default")
        """
        start = time.perf_counter()
        workspace = get_workspace(user_id)
        # If user is not "default", validate and optionally copy into workspace
        if user_id != "default":
            try:
                workspace.require_access(path)
            except WorkspaceError:
                path = str(workspace.copy_to_workspace(path))
        try:
            user_projects = workspace.projects
            if project_name:
                user_projects.update_status(project_name, "importing")
            kwargs = {}
            if language:
                kwargs["language"] = language
            if program_name:
                kwargs["program_name"] = program_name
            result = backend.import_binary(path, **kwargs)
            if project_name:
                user_projects.update_status(project_name, "ready", {
                    "architecture": result.get("architecture", ""),
                    "entry_point": result.get("entry_point", ""),
                    "image_base": result.get("image_base", ""),
                })
            elapsed = round((time.perf_counter() - start) * 1000)
            data = {k: v for k, v in result.items() if k != "success"}
            return {"success": True, "data": data, "metadata": {"execution_time_ms": elapsed}}
        except BackendError as e:
            if project_name:
                try:
                    user_projects.update_status(project_name, "error", {"error_message": str(e)})
                except ProjectManagerError:
                    pass
            elapsed = round((time.perf_counter() - start) * 1000)
            return {
                "success": False,
                "error": {"code": e.code, "message": str(e), "details": {}},
                "metadata": {"execution_time_ms": elapsed},
            }

    # ── function listing ────────────────────────────────────────

    @mcp.tool()
    def list_functions(path: str, filter: str = "", offset: int = 0, limit: int = 50) -> dict[str, Any]:
        """List all functions in the binary with optional name filter and pagination.

        Args:
            path: Absolute path to the binary file
            filter: Optional substring filter on function name
            offset: Pagination offset (default 0)
            limit: Max results per page (default 50)
        """
        return _call(backend.list_functions, path, filter=filter, offset=offset, limit=limit)

    # ── decompile ────────────────────────────────────────────────

    @mcp.tool()
    def decompile_function(path: str, name: str) -> dict[str, Any]:
        """Decompile a function by name and return C pseudocode.

        Args:
            path: Absolute path to the binary file
            name: Function name to decompile
        """
        return _call(backend.decompile_function, path, name)

    @mcp.tool()
    def disassemble_function(path: str, name: str) -> dict[str, Any]:
        """Disassemble a function by name and return assembly instructions.

        Args:
            path: Absolute path to the binary file
            name: Function name to disassemble
        """
        return _call(backend.disassemble_function, path, name)

    # ── function lookup ─────────────────────────────────────────

    @mcp.tool()
    def get_function_by_name(path: str, name: str) -> dict[str, Any]:
        """Look up a function by name and return its address and signature.

        Args:
            path: Absolute path to the binary file
            name: Function name
        """
        return _call(backend.get_function_by_name, path, name)

    @mcp.tool()
    def get_function_at(path: str, address: str) -> dict[str, Any]:
        """Get the function at a specific address. Returns the function that starts at or contains the address.

        Args:
            path: Absolute path to the binary file
            address: Address as hex string (e.g. "0x401000")
        """
        return _call(backend.get_function_at, path, address)

    @mcp.tool()
    def address_in_function(path: str, address: str) -> dict[str, Any]:
        """Check if an address falls within any function, and return the containing function.

        Args:
            path: Absolute path to the binary file
            address: Address as hex string (e.g. "0x401005")
        """
        return _call(backend.address_in_function, path, address)

    # ── strings ─────────────────────────────────────────────────

    @mcp.tool()
    def list_strings(path: str, pattern: str = "", limit: int = 100, offset: int = 0,
                     search_type: str = "contains", encoding: str = "utf-8") -> dict[str, Any]:
        """Search for ASCII strings in the binary (defined data + raw scan).

        Args:
            path: Absolute path to the binary file
            pattern: Optional search pattern
            limit: Max results (default 100)
            offset: Pagination offset (default 0)
            search_type: "contains" (case-insensitive, default), "exact" (case-sensitive), or "regex"
            encoding: String encoding label (default "utf-8")
        """
        return _call(backend.list_strings, path, pattern=pattern, limit=limit, offset=offset,
                                        search_type=search_type, encoding=encoding)

    # ── cross-references ────────────────────────────────────────

    @mcp.tool()
    def get_xrefs_to(path: str, address: str, reference_type: str = "") -> dict[str, Any]:
        """Get all cross-references pointing TO an address, optionally filtered by type.

        Args:
            path: Absolute path to the binary file
            address: Target address as hex string (e.g. "0x401000")
            reference_type: Optional filter: "code_read", "code_write", "code_exec", "data_read", "data_write"
        """
        return _call(backend.get_xrefs_to, path, address, reference_type=reference_type)

    @mcp.tool()
    def get_xrefs_from(path: str, address: str, reference_type: str = "") -> dict[str, Any]:
        """Get all cross-references originating FROM an address, optionally filtered by type.

        Args:
            path: Absolute path to the binary file
            address: Source address as hex string (e.g. "0x401000")
            reference_type: Optional filter: "code_read", "code_write", "code_exec", "data_read", "data_write"
        """
        return _call(backend.get_xrefs_from, path, address, reference_type=reference_type)

    # ── callgraph ───────────────────────────────────────────────

    @mcp.tool()
    def get_callers(path: str, name: str) -> dict[str, Any]:
        """Get all functions that CALL the specified function.

        Args:
            path: Absolute path to the binary file
            name: Target function name
        """
        return _call(backend.get_callers, path, name)

    @mcp.tool()
    def get_callees(path: str, name: str) -> dict[str, Any]:
        """Get all functions that ARE CALLED BY the specified function.

        Args:
            path: Absolute path to the binary file
            name: Caller function name
        """
        return _call(backend.get_callees, path, name)

    @mcp.tool()
    def get_callgraph(path: str, name: str, depth: int = 3, direction: str = "both") -> dict[str, Any]:
        """Build a call graph (nodes + edges) starting from a function up to a given depth.

        Args:
            path: Absolute path to the binary file
            name: Starting function name
            depth: Max call depth (default 3)
            direction: "callers", "callees", or "both" (default)
        """
        return _call(backend.get_callgraph, path, name, depth=depth, direction=direction)

    # ── symbols ─────────────────────────────────────────────────

    @mcp.tool()
    def list_symbols(path: str, filter: str = "", limit: int = 100, offset: int = 0) -> dict[str, Any]:
        """List all symbols (labels, imports, exports) in the binary.

        Args:
            path: Absolute path to the binary file
            filter: Optional substring filter
            limit: Max results (default 100)
            offset: Pagination offset (default 0)
        """
        return _call(backend.list_symbols, path, filter=filter, limit=limit, offset=offset)

    @mcp.tool()
    def list_imports(path: str) -> dict[str, Any]:
        """List external imports (functions from shared libraries).

        Args:
            path: Absolute path to the binary file
        """
        return _call(backend.list_imports, path)

    @mcp.tool()
    def list_exports(path: str) -> dict[str, Any]:
        """List exported entry points.

        Args:
            path: Absolute path to the binary file
        """
        return _call(backend.list_exports, path)

    # ── program info ────────────────────────────────────────────

    @mcp.tool()
    def get_program_info(path: str) -> dict[str, Any]:
        """Get program-level metadata: architecture, entry point, image base.

        Args:
            path: Absolute path to the binary file
        """
        return _call(backend.get_program_info, path)

    # ── memory ──────────────────────────────────────────────────

    @mcp.tool()
    def list_memory_blocks(path: str) -> dict[str, Any]:
        """List memory blocks with addresses, sizes, and permissions.

        Args:
            path: Absolute path to the binary file
        """
        return _call(backend.list_memory_blocks, path)

    # ── rename ──────────────────────────────────────────────────

    @mcp.tool()
    def rename_function(path: str, old_name: str, new_name: str) -> dict[str, Any]:
        """Rename a function in the binary.

        Args:
            path: Absolute path to the binary file
            old_name: Current function name
            new_name: New function name
        """
        return _call(backend.rename_function, path, old_name, new_name)

    @mcp.tool()
    def rename_symbol(path: str, address: str, new_name: str) -> dict[str, Any]:
        """Rename a symbol/label at an address.

        Args:
            path: Absolute path to the binary file
            address: Address of the symbol (e.g. "0x401000")
            new_name: New symbol name
        """
        return _call(backend.rename_symbol, path, address, new_name)

    # ── comments ──────────────────────────────────────────────────

    @mcp.tool()
    def set_comment(path: str, address: str, comment: str, comment_type: str = "eol") -> dict[str, Any]:
        """Set a comment at an address.

        Args:
            path: Absolute path to the binary file
            address: Target address (e.g. "0x401000")
            comment: Comment text (empty string to clear)
            comment_type: "eol" (default), "pre", "post", "plate", or "repeatable"
        """
        return _call(backend.set_comment, path, address, comment, comment_type=comment_type)

    @mcp.tool()
    def get_comment(path: str, address: str, comment_type: str = "eol") -> dict[str, Any]:
        """Get a comment at an address.

        Args:
            path: Absolute path to the binary file
            address: Target address (e.g. "0x401000")
            comment_type: "eol" (default), "pre", "post", "plate", or "repeatable"
        """
        return _call(backend.get_comment, path, address, comment_type=comment_type)

    @mcp.tool()
    def list_comments(path: str, pattern: str = "", offset: int = 0, limit: int = 100) -> dict[str, Any]:
        """List EOL comments in the binary with optional pattern filter.

        Args:
            path: Absolute path to the binary file
            pattern: Optional substring filter
            offset: Pagination offset (default 0)
            limit: Max results per page (default 100)
        """
        return _call(backend.list_comments, path, pattern=pattern, offset=offset, limit=limit)

    # ── project management ───────────────────────────────────────

    @mcp.tool()
    def create_project(project_name: str, binary_path: str = "",
                       user_id: str = "default") -> dict[str, Any]:
        """Create a new analysis project in the user's workspace.

        Args:
            project_name: Unique project name
            binary_path: Optional path to the binary file to associate
            user_id: User ID for workspace isolation (default "default")
        """
        return _call(get_workspace(user_id).projects.create_project, project_name, binary_path=binary_path)

    @mcp.tool()
    def delete_project(project_name: str, user_id: str = "default") -> dict[str, Any]:
        """Delete a project and its associated Ghidra analysis data.

        Args:
            project_name: Project name to delete
            user_id: User ID for workspace isolation (default "default")
        """
        return _call(get_workspace(user_id).projects.delete_project, project_name)

    @mcp.tool()
    def list_projects(include_deleted: bool = False, user_id: str = "default") -> dict[str, Any]:
        """List all projects in the user's workspace with status and metadata.

        Args:
            include_deleted: Whether to include deleted projects (default False)
            user_id: User ID for workspace isolation (default "default")
        """
        return _call(get_workspace(user_id).projects.list_projects, include_deleted=include_deleted)

    @mcp.tool()
    def get_project_info(project_name: str, user_id: str = "default") -> dict[str, Any]:
        """Get detailed information about a project in the user's workspace.

        Args:
            project_name: Project name to query
            user_id: User ID for workspace isolation (default "default")
        """
        return _call(get_workspace(user_id).projects.get_project_info, project_name)

    # ── MinIO storage ─────────────────────────────────────────────

    @mcp.tool()
    def minio_health() -> dict[str, Any]:
        """Check MinIO connectivity and return bucket info."""
        return _call(minio_storage.check_health)

    @mcp.tool()
    def minio_upload(file_path: str, object_name: str = "",
                     user_id: str = "default") -> dict[str, Any]:
        """Upload a local file to user-scoped MinIO storage.

        Args:
            file_path: Absolute path to the local file to upload
            object_name: Destination object name (auto-prefixed with user scope)
            user_id: User ID for storage isolation (default "default")
        """
        key = get_workspace(user_id).minio_key(object_name) if object_name else ""
        return _call(minio_storage.upload_file, file_path, key or None)

    @mcp.tool()
    def minio_download(object_name: str, output_path: str = "",
                       user_id: str = "default") -> dict[str, Any]:
        """Download a file from user-scoped MinIO storage.

        Args:
            object_name: Object name in the bucket (auto-prefixed with user scope)
            output_path: Local destination path (default: temp file)
            user_id: User ID for storage isolation (default "default")
        """
        key = get_workspace(user_id).minio_key(object_name)
        return _call(minio_storage.download_file, key, output_path or None)

    @mcp.tool()
    def minio_list(prefix: str = "", user_id: str = "default") -> dict[str, Any]:
        """List objects in the user's MinIO bucket scope.

        Args:
            prefix: Optional object name prefix (auto-prefixed with user scope)
            user_id: User ID for storage isolation (default "default")
        """
        full_prefix = get_workspace(user_id).minio_key(prefix) if prefix else get_workspace(user_id).minio_prefix
        return _call(minio_storage.list_objects, prefix=full_prefix)

    @mcp.tool()
    def minio_delete(object_name: str, user_id: str = "default") -> dict[str, Any]:
        """Delete an object from user-scoped MinIO storage.

        Args:
            object_name: Object name to delete (auto-prefixed with user scope)
            user_id: User ID for storage isolation (default "default")
        """
        key = get_workspace(user_id).minio_key(object_name)
        return _call(minio_storage.delete_object, key)

    @mcp.tool()
    def minio_presigned_url(object_name: str, expires_sec: int = 3600,
                            user_id: str = "default") -> dict[str, Any]:
        """Generate a temporary presigned URL for a user-scoped object.

        Args:
            object_name: Object name in the bucket (auto-prefixed with user scope)
            expires_sec: URL validity in seconds (default 3600 = 1 hour)
            user_id: User ID for storage isolation (default "default")
        """
        key = get_workspace(user_id).minio_key(object_name)
        return _call(minio_storage.presigned_url, key, expires_sec)

    @mcp.tool()
    def minio_upload_result(data_json: str, object_name: str,
                            user_id: str = "default") -> dict[str, Any]:
        """Upload analysis results (JSON) to user-scoped MinIO storage.

        Args:
            data_json: JSON-serialized analysis data
            object_name: Destination object name (auto-prefixed with user scope)
            user_id: User ID for storage isolation (default "default")
        """
        start = time.perf_counter()
        try:
            import json as _json
            data = _json.loads(data_json)
            key = get_workspace(user_id).minio_key(object_name)
            result = minio_storage.upload_result(data, key)
            rdata = {k: v for k, v in result.items() if k != "success"}
            elapsed = round((time.perf_counter() - start) * 1000)
            return {"success": True, "data": rdata, "metadata": {"execution_time_ms": elapsed}}
        except (MinioBackendError, _json.JSONDecodeError) as e:
            elapsed = round((time.perf_counter() - start) * 1000)
            return {
                "success": False,
                "error": {"code": getattr(e, "code", "JSON_PARSE_ERROR"), "message": str(e), "details": {}},
                "metadata": {"execution_time_ms": elapsed},
            }

    # ── user management ───────────────────────────────────────────

    @mcp.tool()
    def list_mcp_users() -> dict[str, Any]:
        """List all user IDs that have workspace data."""
        users = list_users()
        return {"success": True, "data": {"users": users}, "metadata": {"execution_time_ms": 0}}

    @mcp.tool()
    def delete_mcp_user(user_id: str) -> dict[str, Any]:
        """Delete a user and all their project/MinIO data.

        Args:
            user_id: User ID to delete
        """
        return _call(delete_user, user_id)

    return mcp


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        ghidra_install, java_home = _resolve_paths(
            args.ghidra_install_dir, args.java_home
        )
    except BackendError as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1

    backend = GhidraBackend(ghidra_install, java_home)
    mcp = create_app(backend)

    if args.transport == "tcp":
        mcp.run(transport="tcp", host=args.host, port=args.port)
    else:
        mcp.run(transport="stdio")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
