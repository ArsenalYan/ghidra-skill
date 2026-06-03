"""Ghidra backend wrapping PyGhidra for binary analysis tools."""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from pathlib import Path
from typing import Any

import pyghidra


class BackendError(RuntimeError):
    """Raised when a backend operation fails with an error code."""

    def __init__(self, message: str, code: str = "INTERNAL_ERROR"):
        super().__init__(message)
        self.code = code


_MAX_FILE_SIZE = 100 * 1024 * 1024  # 100MB


class GhidraBackend:
    """High-level Ghidra operations exposed as MCP tools."""

    def __init__(self, ghidra_install: str, java_home: str):
        self._ghidra_install = ghidra_install
        self._java_home = java_home
        self._started = False
        self._current_path: str | None = None

    def _ensure_env(self) -> None:
        """Set env vars before any pyghidra call. pyghidra.open_program()
        creates a new launcher that reads GHIDRA_INSTALL_DIR from the env."""
        os.environ["GHIDRA_INSTALL_DIR"] = self._ghidra_install
        os.environ["JAVA_HOME"] = self._java_home
        os.environ["PATH"] = os.environ.get("PATH", "") + f":{self._java_home}/bin"

    def _ensure_started(self) -> None:
        self._ensure_env()
        if self._started:
            return
        pyghidra.start()
        self._started = True

    # ── binary import ──────────────────────────────────────────────

    def import_binary(
        self,
        path: str,
        language: str | None = None,
        program_name: str | None = None,
    ) -> dict[str, Any]:
        """Import a binary file into Ghidra and run auto-analysis."""
        self._ensure_started()
        binary_path = Path(path)
        if not binary_path.exists():
            raise BackendError(f"binary not found: {path}", code="BINARY_NOT_FOUND")
        file_size = binary_path.stat().st_size
        if file_size > _MAX_FILE_SIZE:
            raise BackendError(
                f"file too large: {file_size} bytes (max {_MAX_FILE_SIZE})",
                code="FILE_TOO_LARGE",
            )
        name = program_name or binary_path.name
        self._current_path = str(binary_path.resolve())
        self._clean_ghidra_project(self._current_path)
        self._ensure_env()
        with pyghidra.open_program(self._current_path, language=language) as ctx:
            program = ctx.getCurrentProgram()
            info = self._program_summary(program, name)
        self._current_path = str(binary_path.resolve())
        return {"success": True, **info}

    @staticmethod
    def _clean_ghidra_project(binary_path: str) -> None:
        proj = binary_path + ".ghidra"
        if os.path.exists(proj):
            shutil.rmtree(proj)

    def _program_summary(self, program: Any, name: str) -> dict[str, Any]:
        from ghidra.program.flatapi import FlatProgramAPI

        fpapi = FlatProgramAPI(program)
        try:
            entry = program.getExecutablePath()
        except Exception:
            entry = str(fpapi.getCurrentAddress())
        return {
            "program_name": name,
            "entry_point": str(entry),
            "architecture": str(program.getLanguageID()),
            "image_base": str(program.getImageBase()),
            "analysis_status": "ready",
        }

    # ── function listing ────────────────────────────────────────────

    def list_functions(
        self, path: str, filter: str = "", offset: int = 0, limit: int = 50
    ) -> dict[str, Any]:
        """List all functions in the binary with optional name filter."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            fm = program.getFunctionManager()
            funcs = fm.getFunctions(True)
            all_funcs = []
            for f in funcs:
                fname = f.getName()
                if filter and filter.lower() not in fname.lower():
                    continue
                all_funcs.append({
                    "name": fname,
                    "address": str(f.getEntryPoint()),
                    "signature": str(f.getSignature()),
                })
            total = len(all_funcs)
            page = all_funcs[offset : offset + limit]
            return {
                "success": True,
                "functions": page,
                "total": total,
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(page) < total,
            }

    # ── decompile ───────────────────────────────────────────────────

    def decompile_function(self, path: str, name: str) -> dict[str, Any]:
        """Decompile a function by name and return C pseudocode with locals/params."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            from ghidra.program.flatapi import FlatProgramAPI
            from ghidra.app.decompiler.flatapi import FlatDecompilerAPI

            fpapi = FlatProgramAPI(program)
            fdapi = FlatDecompilerAPI(fpapi)
            func = fpapi.getFunction(name)
            if func is None:
                raise BackendError(f"function not found: {name}", code="FUNCTION_NOT_FOUND")
            pseudocode = str(fdapi.decompile(func))
            params = []
            for p in func.getParameters():
                params.append({
                    "name": p.getName(),
                    "type": str(p.getDataType()),
                    "ordinal": p.getOrdinal(),
                })
            local_vars = []
            param_names = {p.getName() for p in func.getParameters()}
            for var in func.getAllVariables():
                vname = var.getName()
                if vname not in param_names and not vname.startswith("param_"):
                    local_vars.append({
                        "name": vname,
                        "type": str(var.getDataType()),
                        "storage": str(var.getVariableStorage()),
                    })
            return {
                "success": True,
                "name": func.getName(),
                "address": str(func.getEntryPoint()),
                "signature": str(func.getSignature()),
                "pseudocode": pseudocode,
                "parameters": params,
                "local_variables": local_vars,
            }

    def disassemble_function(self, path: str, name: str) -> dict[str, Any]:
        """Disassemble a function by name and return assembly instructions."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            from ghidra.program.flatapi import FlatProgramAPI

            fpapi = FlatProgramAPI(program)
            func = fpapi.getFunction(name)
            if func is None:
                raise BackendError(f"function not found: {name}", code="FUNCTION_NOT_FOUND")
            listing = program.getListing()
            body = func.getBody()
            instructions = []
            ins_iter = listing.getInstructions(body, True)
            while ins_iter.hasNext():
                ins = ins_iter.next()
                instructions.append(f"{ins.getAddress()}: {ins}")
            return {
                "success": True,
                "name": func.getName(),
                "address": str(func.getEntryPoint()),
                "instructions": instructions,
            }

    # ── function lookup ─────────────────────────────────────────────

    def get_function_by_name(self, path: str, name: str) -> dict[str, Any]:
        """Get function info by name."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            from ghidra.program.flatapi import FlatProgramAPI

            fpapi = FlatProgramAPI(program)
            func = fpapi.getFunction(name)
            if func is None:
                raise BackendError(f"function not found: {name}", code="FUNCTION_NOT_FOUND")
            return {
                "success": True,
                "name": func.getName(),
                "address": str(func.getEntryPoint()),
                "signature": str(func.getSignature()),
            }

    def get_function_at(self, path: str, address: str) -> dict[str, Any]:
        """Get the function that starts at or contains an address."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            fm = program.getFunctionManager()
            addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
            func = fm.getFunctionAt(addr)
            if func is None:
                raise BackendError(f"no function at {address}", code="FUNCTION_NOT_FOUND")
            return {
                "success": True,
                "name": func.getName(),
                "address": str(func.getEntryPoint()),
                "signature": str(func.getSignature()),
            }

    def address_in_function(self, path: str, address: str) -> dict[str, Any]:
        """Check if an address is within a function, return containing function."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            fm = program.getFunctionManager()
            addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
            if fm.isInFunction(addr):
                func = fm.getFunctionContaining(addr)
                return {
                    "success": True,
                    "in_function": True,
                    "name": func.getName(),
                    "address": str(func.getEntryPoint()),
                    "query_address": address,
                }
            return {
                "success": True,
                "in_function": False,
                "query_address": address,
            }

    # ── strings ─────────────────────────────────────────────────────

    def list_strings(
        self,
        path: str,
        pattern: str = "",
        limit: int = 100,
        offset: int = 0,
        search_type: str = "contains",
        encoding: str = "utf-8",
    ) -> dict[str, Any]:
        """Search for strings in the binary (defined strings + raw ASCII scan).

        Args:
            path: Absolute path to the binary file
            pattern: Search pattern
            limit: Max results (default 100)
            offset: Pagination offset (default 0)
            search_type: "contains" (case-insensitive), "exact" (case-sensitive), or "regex"
            encoding: String encoding label (informational, default "utf-8")
        """
        self._ensure_env()

        def _matches(val: str) -> bool:
            if not pattern:
                return True
            if search_type == "exact":
                return val == pattern
            elif search_type == "regex":
                try:
                    return bool(re.search(pattern, val))
                except re.error:
                    return pattern.lower() in val.lower()
            else:
                return pattern.lower() in val.lower()

        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            listing = program.getListing()
            mem = program.getMemory()
            strings = []
            seen = set()

            # 1. Collect defined string data
            for block in mem.getBlocks():
                addr = block.getStart()
                end = block.getEnd()
                while addr.compareTo(end) <= 0:
                    data = listing.getDataAt(addr)
                    if data is not None:
                        dt = data.getDataType()
                        if dt is not None and "String" in str(dt):
                            val = str(data.getDefaultValueRepresentation())
                            key = str(addr)
                            if key not in seen and _matches(val):
                                seen.add(key)
                                strings.append({
                                    "address": key,
                                    "value": val,
                                    "length": data.getLength(),
                                    "encoding": encoding,
                                })
                        step = max(data.getLength(), 1)
                        addr = addr.add(step)
                        continue
                    addr = addr.add(1)

            # 2. Raw ASCII scan for strings not captured as defined data
            raw_strings = self._scan_raw_ascii(program, seen, pattern, search_type)
            for rs in raw_strings:
                rs["encoding"] = encoding
            strings.extend(raw_strings)
            strings.sort(key=lambda s: s["address"])

            total = len(strings)
            page = strings[offset : offset + limit]
            return {
                "success": True,
                "strings": page,
                "total": total,
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(page) < total,
            }

    @staticmethod
    def _scan_raw_ascii(
        program: Any, seen: set[str], pattern: str, search_type: str = "contains"
    ) -> list[dict[str, Any]]:
        """Scan memory for ASCII sequences of length >= 4 using FlatProgramAPI."""
        from ghidra.program.flatapi import FlatProgramAPI

        def _matches(val: str) -> bool:
            if not pattern:
                return True
            if search_type == "exact":
                return val == pattern
            elif search_type == "regex":
                try:
                    return bool(re.search(pattern, val))
                except re.error:
                    return pattern.lower() in val.lower()
            else:
                return pattern.lower() in val.lower()

        results = []
        fpapi = FlatProgramAPI(program)
        mem = program.getMemory()
        min_len = 4
        for block in mem.getBlocks():
            if not block.isRead() or not block.isLoaded():
                continue
            try:
                size = block.getSize()
                if size > 2 * 1024 * 1024:  # skip blocks > 2MB
                    continue
                data = bytes(fpapi.getBytes(block.getStart(), int(size)))
            except Exception:
                continue

            i = 0
            while i < len(data):
                if 0x20 <= data[i] < 0x7f:
                    j = i
                    while j < len(data) and 0x20 <= data[j] < 0x7f:
                        j += 1
                    if j - i >= min_len:
                        raw = data[i:j].decode("ascii", errors="replace")
                        addr = block.getStart().add(i)
                        key = str(addr)
                        if key not in seen and _matches(raw):
                            seen.add(key)
                            results.append({
                                "address": key,
                                "value": raw,
                                "length": j - i,
                            })
                    i = j
                else:
                    i += 1
        return results

    # ── cross-references ────────────────────────────────────────────

    def _collect_xrefs(self, refs: Any) -> list[dict[str, Any]]:
        """Collect cross-references from an iterator or array."""
        xrefs = []
        if hasattr(refs, "hasNext"):
            while refs.hasNext():
                ref = refs.next()
                xrefs.append(self._xref_to_dict(ref))
        else:
            for ref in refs:
                xrefs.append(self._xref_to_dict(ref))
        return xrefs

    @staticmethod
    def _xref_to_dict(ref: Any) -> dict[str, Any]:
        return {
            "from": str(ref.getFromAddress()),
            "to": str(ref.getToAddress()),
            "type": str(ref.getReferenceType()),
        }

    def get_xrefs_to(self, path: str, address: str, reference_type: str = "") -> dict[str, Any]:
        """Get all cross-references to an address, optionally filtered by type.

        Args:
            path: Absolute path to the binary file
            address: Target address
            reference_type: Optional filter: code_read/code_write/code_exec/data_read/data_write
        """
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
            xrefs = self._collect_xrefs(program.getReferenceManager().getReferencesTo(addr))
            if reference_type:
                xrefs = [x for x in xrefs if self._xref_matches_type(x["type"], reference_type)]
            return {"success": True, "address": address, "xrefs_to": xrefs, "count": len(xrefs)}

    def get_xrefs_from(self, path: str, address: str, reference_type: str = "") -> dict[str, Any]:
        """Get all cross-references from an address, optionally filtered by type.

        Args:
            path: Absolute path to the binary file
            address: Source address
            reference_type: Optional filter: code_read/code_write/code_exec/data_read/data_write
        """
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
            xrefs = self._collect_xrefs(program.getReferenceManager().getReferencesFrom(addr))
            if reference_type:
                xrefs = [x for x in xrefs if self._xref_matches_type(x["type"], reference_type)]
            return {"success": True, "address": address, "xrefs_from": xrefs, "count": len(xrefs)}

    @staticmethod
    def _xref_matches_type(ref_type: str, requested: str) -> bool:
        """Match a Ghidra reference type string against a simplified type category."""
        rt = ref_type.upper()
        r = requested.lower()
        if "CALL" in rt or "UNCONDITIONAL_JUMP" in rt or "CONDITIONAL_JUMP" in rt:
            cat = "code_exec"
        elif "DATA" in rt:
            if "WRITE" in rt:
                cat = "data_write"
            else:
                cat = "data_read"
        elif "WRITE" in rt:
            cat = "code_write"
        elif "READ" in rt:
            cat = "code_read"
        else:
            cat = "code_exec"
        return cat == r

    # ── callgraph ───────────────────────────────────────────────────

    def get_callers(self, path: str, name: str) -> dict[str, Any]:
        """Get all functions that call the specified function."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            fm = program.getFunctionManager()
            from ghidra.program.flatapi import FlatProgramAPI

            fpapi = FlatProgramAPI(program)
            func = fpapi.getFunction(name)
            if func is None:
                raise BackendError(f"function not found: {name}", code="FUNCTION_NOT_FOUND")
            callers = []
            refs = program.getReferenceManager().getReferencesTo(func.getEntryPoint())
            while refs.hasNext():
                ref = refs.next()
                if ref.getReferenceType().isCall():
                    caller = fm.getFunctionContaining(ref.getFromAddress())
                    if caller is not None:
                        callers.append({
                            "name": caller.getName(),
                            "address": str(caller.getEntryPoint()),
                        })
            return {
                "success": True,
                "function": name,
                "callers": callers,
                "count": len(callers),
            }

    def get_callees(self, path: str, name: str) -> dict[str, Any]:
        """Get all functions called by the specified function."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            from ghidra.program.flatapi import FlatProgramAPI
            from ghidra.util.task import TaskMonitor

            fpapi = FlatProgramAPI(program)
            func = fpapi.getFunction(name)
            if func is None:
                raise BackendError(f"function not found: {name}")
            callees = []
            for callee in func.getCalledFunctions(TaskMonitor.DUMMY):
                callees.append({
                    "name": callee.getName(),
                    "address": str(callee.getEntryPoint()),
                })
            return {
                "success": True,
                "function": name,
                "callees": callees,
                "count": len(callees),
            }

    def get_callgraph(
        self,
        path: str,
        name: str,
        depth: int = 3,
        direction: str = "both",
    ) -> dict[str, Any]:
        """Build a call graph starting from a function.

        Args:
            path: Absolute path to the binary file
            name: Starting function name
            depth: Max call depth (default 3)
            direction: "callers", "callees", or "both" (default)
        """
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            from ghidra.program.flatapi import FlatProgramAPI
            from ghidra.util.task import TaskMonitor

            fpapi = FlatProgramAPI(program)
            root = fpapi.getFunction(name)
            if root is None:
                raise BackendError(f"function not found: {name}", code="FUNCTION_NOT_FOUND")

            fm = program.getFunctionManager()
            rm = program.getReferenceManager()
            nodes = {}
            edges = []

            def _add_node(f: Any) -> str:
                key = str(f.getEntryPoint())
                if key not in nodes:
                    nodes[key] = {
                        "name": f.getName(),
                        "address": key,
                    }
                return key

            def _bfs(start: Any, follow_callers: bool, follow_callees: bool, max_depth: int):
                visited = {str(start.getEntryPoint())}
                _add_node(start)
                frontier = {(str(start.getEntryPoint()), start, 0)}
                while frontier:
                    new_frontier = set()
                    for parent_key, func, level in frontier:
                        if level >= max_depth:
                            continue
                        if follow_callees:
                            for callee in func.getCalledFunctions(TaskMonitor.DUMMY):
                                ckey = _add_node(callee)
                                edges.append({"from": parent_key, "to": ckey, "type": "callee"})
                                if ckey not in visited:
                                    visited.add(ckey)
                                    new_frontier.add((ckey, callee, level + 1))
                        if follow_callers:
                            refs = rm.getReferencesTo(func.getEntryPoint())
                            while refs.hasNext():
                                ref = refs.next()
                                if ref.getReferenceType().isCall():
                                    caller = fm.getFunctionContaining(ref.getFromAddress())
                                    if caller is not None:
                                        ckey = _add_node(caller)
                                        edges.append({"from": ckey, "to": parent_key, "type": "caller"})
                                        if ckey not in visited:
                                            visited.add(ckey)
                                            new_frontier.add((ckey, caller, level + 1))
                    frontier = new_frontier

            follow_callers = direction in ("callers", "both")
            follow_callees = direction in ("callees", "both")
            _bfs(root, follow_callers, follow_callees, depth)

            return {
                "success": True,
                "root_function": name,
                "depth": depth,
                "direction": direction,
                "nodes": list(nodes.values()),
                "edges": edges,
                "node_count": len(nodes),
                "edge_count": len(edges),
            }

    # ── symbols ─────────────────────────────────────────────────────

    def list_symbols(
        self, path: str, filter: str = "", limit: int = 100, offset: int = 0
    ) -> dict[str, Any]:
        """List symbols (imports, exports, labels) in the binary."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            sym_table = program.getSymbolTable()
            symbols = []
            sym_iter = sym_table.getAllSymbols(True)
            while sym_iter.hasNext():
                sym = sym_iter.next()
                sname = sym.getName()
                if filter and filter.lower() not in sname.lower():
                    continue
                symbols.append({
                    "name": sname,
                    "address": str(sym.getAddress()),
                    "type": str(sym.getSymbolType()),
                    "primary": sym.isPrimary(),
                })
            total = len(symbols)
            page = symbols[offset : offset + limit]
            return {
                "success": True,
                "symbols": page,
                "total": total,
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(page) < total,
            }

    def list_imports(self, path: str) -> dict[str, Any]:
        """List external imports."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            sym_table = program.getSymbolTable()
            imports = []
            sym_iter = sym_table.getExternalSymbols()
            while sym_iter.hasNext():
                sym = sym_iter.next()
                ns = sym.getParentNamespace()
                library = ns.getName() if ns else "unknown"
                imports.append({
                    "name": sym.getName(),
                    "address": str(sym.getAddress()),
                    "library": library,
                })
            return {"success": True, "imports": imports, "count": len(imports)}

    def list_exports(self, path: str) -> dict[str, Any]:
        """List exported entry points."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            sym_table = program.getSymbolTable()
            exports = []
            addr_iter = sym_table.getExternalEntryPointIterator()
            while addr_iter.hasNext():
                addr = addr_iter.next()
                sym = sym_table.getPrimarySymbol(addr)
                exports.append({
                    "name": sym.getName() if sym else str(addr),
                    "address": str(addr),
                })
            return {"success": True, "exports": exports, "count": len(exports)}

    # ── program info ────────────────────────────────────────────────

    def get_program_info(self, path: str) -> dict[str, Any]:
        """Get program-level metadata."""
        self._ensure_started()
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            name = Path(path).name
            return {"success": True, **self._program_summary(program, name)}

    # ── memory ──────────────────────────────────────────────────────

    def list_memory_blocks(self, path: str) -> dict[str, Any]:
        """List memory blocks of the binary."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            mem = program.getMemory()
            blocks = []
            for block in mem.getBlocks():
                blocks.append({
                    "name": block.getName(),
                    "start": str(block.getStart()),
                    "end": str(block.getEnd()),
                    "size": block.getSize(),
                    "read": block.isRead(),
                    "write": block.isWrite(),
                    "execute": block.isExecute(),
                })
            return {"success": True, "memory_blocks": blocks, "count": len(blocks)}

    # ── rename ──────────────────────────────────────────────────────

    def rename_function(self, path: str, old_name: str, new_name: str) -> dict[str, Any]:
        """Rename a function."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            from ghidra.program.flatapi import FlatProgramAPI
            from ghidra.program.model.symbol import SourceType

            fpapi = FlatProgramAPI(program)
            func = fpapi.getFunction(old_name)
            if func is None:
                raise BackendError(f"function not found: {old_name}", code="FUNCTION_NOT_FOUND")
            func.setName(new_name, SourceType.USER_DEFINED)
            return {
                "success": True,
                "old_name": old_name,
                "new_name": func.getName(),
                "address": str(func.getEntryPoint()),
            }

    def rename_symbol(self, path: str, address: str, new_name: str) -> dict[str, Any]:
        """Rename a symbol/label at an address."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            from ghidra.program.model.symbol import SourceType

            addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
            sym_table = program.getSymbolTable()
            sym = sym_table.getPrimarySymbol(addr)
            if sym is None:
                raise BackendError(f"no symbol at {address}", code="SYMBOL_NOT_FOUND")
            old_name = sym.getName()
            sym.setName(new_name, SourceType.USER_DEFINED)
            return {
                "success": True,
                "old_name": old_name,
                "new_name": new_name,
                "address": address,
            }

    # ── comments ───────────────────────────────────────────────────────

    def set_comment(
        self, path: str, address: str, comment: str, comment_type: str = "eol"
    ) -> dict[str, Any]:
        """Set a comment at an address.

        Args:
            path: Absolute path to the binary file
            address: Target address
            comment: Comment text (empty string to clear)
            comment_type: One of "eol", "pre", "post", "plate", "repeatable"
        """
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            from ghidra.program.model.listing import CodeUnit

            type_map = {
                "eol": CodeUnit.EOL_COMMENT,
                "pre": CodeUnit.PRE_COMMENT,
                "post": CodeUnit.POST_COMMENT,
                "plate": CodeUnit.PLATE_COMMENT,
                "repeatable": CodeUnit.REPEATABLE_COMMENT,
            }
            ct = type_map.get(comment_type, CodeUnit.EOL_COMMENT)

            addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
            listing = program.getListing()
            listing.setComment(addr, ct, comment)
            return {
                "success": True,
                "address": address,
                "comment_type": comment_type,
                "comment": comment,
            }

    def get_comment(
        self, path: str, address: str, comment_type: str = "eol"
    ) -> dict[str, Any]:
        """Get a specific type of comment at an address.

        Args:
            path: Absolute path to the binary file
            address: Target address
            comment_type: One of "eol", "pre", "post", "plate", "repeatable"
        """
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            from ghidra.program.model.listing import CodeUnit

            type_map = {
                "eol": CodeUnit.EOL_COMMENT,
                "pre": CodeUnit.PRE_COMMENT,
                "post": CodeUnit.POST_COMMENT,
                "plate": CodeUnit.PLATE_COMMENT,
                "repeatable": CodeUnit.REPEATABLE_COMMENT,
            }
            ct = type_map.get(comment_type, CodeUnit.EOL_COMMENT)

            addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(address)
            listing = program.getListing()
            text = listing.getComment(ct, addr)
            return {
                "success": True,
                "address": address,
                "comment_type": comment_type,
                "comment": str(text) if text is not None else "",
                "exists": text is not None,
            }

    def list_comments(
        self,
        path: str,
        pattern: str = "",
        offset: int = 0,
        limit: int = 100,
    ) -> dict[str, Any]:
        """List all EOL comments with optional text pattern filter."""
        self._ensure_env()
        with pyghidra.open_program(path) as ctx:
            program = ctx.getCurrentProgram()
            listing = program.getListing()
            mem = program.getMemory()
            comments = []

            for block in mem.getBlocks():
                addr = block.getStart()
                end = block.getEnd()
                while addr.compareTo(end) <= 0:
                    from ghidra.program.model.listing import CodeUnit
                    eol = listing.getComment(CodeUnit.EOL_COMMENT, addr)
                    if eol is not None:
                        text = str(eol)
                        if not pattern or pattern.lower() in text.lower():
                            comments.append({
                                "address": str(addr),
                                "comment": text,
                                "type": "eol",
                            })
                    addr = addr.add(1)
                    if len(comments) >= offset + limit:
                        break

            total = len(comments)
            page = comments[offset : offset + limit]
            return {
                "success": True,
                "comments": page,
                "total": total,
                "offset": offset,
                "limit": limit,
                "has_more": offset + len(page) < total,
            }
