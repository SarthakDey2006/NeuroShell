"""Dependency, cycle, unused-code, architecture, and grounded Q&A analyzers."""

from __future__ import annotations

import os
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from intelligence.embeddings import EmbeddingProvider
from intelligence.project_index import ProjectIndexStore, ProjectIndexer
from memory.manager import MemoryManager


@dataclass(frozen=True)
class DependencyCycle:
    modules: tuple[str, ...]
    edges: tuple[tuple[str, str, int], ...]  # (source_file, target_file, line_number)


@dataclass(frozen=True)
class UnusedReport:
    unused_functions: tuple[dict[str, Any], ...]
    unused_classes: tuple[dict[str, Any], ...]
    unused_imports: tuple[dict[str, Any], ...]
    unreferenced_modules: tuple[str, ...]
    duplicate_symbols: tuple[tuple[str, tuple[str, ...]], ...]
    disclaimer: str = (
        "Heuristic candidates only: dynamic imports, reflection, decorators, entry points, "
        "and framework conventions can cause false positives. Never delete code automatically."
    )


def find_circular_dependencies(index_store: ProjectIndexStore, project_id: str) -> list[DependencyCycle]:
    """Detect import cycles among resolved internal project files using DFS."""
    imports = index_store.list_imports(project_id)
    graph: dict[str, list[tuple[str, int]]] = defaultdict(list)
    for row in imports:
        target = row.get("resolved_rel_path") or ""
        src = row["rel_path"]
        if target and target != src:
            graph[src].append((target, int(row["line_number"])))

    visited: set[str] = set()
    in_stack: set[str] = set()
    stack: list[tuple[str, int]] = []
    seen_cycles: set[tuple[str, ...]] = set()
    cycles: list[DependencyCycle] = []

    def _canonical_rotation(nodes: list[str]) -> tuple[str, ...]:
        min_idx = min(range(len(nodes)), key=lambda i: nodes[i])
        return tuple(nodes[min_idx:] + nodes[:min_idx])

    def _dfs(node: str) -> None:
        visited.add(node)
        in_stack.add(node)
        for nxt, line_no in sorted(graph.get(node, [])):
            if nxt in in_stack:
                start = next(i for i, (n, _ln) in enumerate(stack) if n == nxt)
                cycle_nodes = [n for n, _ln in stack[start:]] + [node]
                # Deduplicate consecutive if same
                ordered = []
                for item in cycle_nodes:
                    if not ordered or ordered[-1] != item:
                        ordered.append(item)
                canon = _canonical_rotation(ordered)
                if canon not in seen_cycles and len(canon) >= 2:
                    seen_cycles.add(canon)
                    edges: list[tuple[str, str, int]] = []
                    for i in range(start, len(stack) - 1):
                        edges.append((stack[i][0], stack[i + 1][0], stack[i + 1][1]))
                    edges.append((node, nxt, line_no))
                    cycles.append(DependencyCycle(modules=canon, edges=tuple(edges)))
            elif nxt not in visited:
                stack.append((nxt, line_no))
                _dfs(nxt)
                stack.pop()
        in_stack.remove(node)

    for start_node in sorted(graph):
        if start_node not in visited:
            stack.append((start_node, 0))
            _dfs(start_node)
            stack.pop()

    return cycles


def analyze_dependencies(index_store: ProjectIndexStore, project_id: str) -> dict[str, Any]:
    """Summarize manifests, internal edges, external imports, and circular cycles."""
    manifests = index_store.list_manifests(project_id)
    imports = index_store.list_imports(project_id)
    internal_edges = [
        {"from": r["rel_path"], "to": r["resolved_rel_path"], "line": r["line_number"], "kind": r["import_kind"]}
        for r in imports
        if r.get("resolved_rel_path")
    ]
    external_by_lang: dict[str, set[str]] = defaultdict(set)
    for r in imports:
        if not r.get("resolved_rel_path"):
            external_by_lang[r["language"]].add(r["raw_target"])
    cycles = find_circular_dependencies(index_store, project_id)

    # Flag obvious manifest-vs-import inconsistencies (Python top-level imports vs requirements/pyproject).
    declared_py: set[str] = set()
    for m in manifests:
        if m["manifest_type"] in {"requirements.txt", "pyproject.toml"}:
            declared_py.update(d.casefold().replace("_", "-") for d in m.get("dependencies", []))
    external_py = {t.split(".", 1)[0].casefold().replace("_", "-") for t in external_by_lang.get("python", set())}
    import sys

    stdlib = {s.casefold().replace("_", "-") for s in sys.stdlib_module_names}
    undeclared_py = sorted(
        pkg
        for pkg in external_py
        if pkg and not pkg.startswith(".") and pkg not in stdlib and declared_py and pkg not in declared_py
    )

    return {
        "manifests": manifests,
        "internal_edge_count": len(internal_edges),
        "internal_edges": internal_edges[:100],
        "external_by_language": {k: sorted(v) for k, v in sorted(external_by_lang.items())},
        "circular_dependencies": cycles,
        "potential_undeclared_python": undeclared_py,
    }


def analyze_unused_code(index_store: ProjectIndexStore, project_id: str) -> UnusedReport:
    """Identify candidate unused functions, classes, imports, modules, and duplicate names."""
    files = index_store.list_files(project_id)
    symbols = index_store.list_all_symbols(project_id)
    imports = index_store.list_imports(project_id)
    relations = index_store.list_relations(project_id)

    referenced_names: set[str] = set()
    for rel in relations:
        if rel["relation_type"] in {"calls", "references", "inherits"}:
            referenced_names.add(rel["target_name"])

    imported_targets: set[str] = {r["resolved_rel_path"] for r in imports if r.get("resolved_rel_path")}
    entry_names = {"main.py", "__init__.py", "__main__.py", "index.js", "index.ts", "app.py", "manage.py"}

    unused_funcs: list[dict[str, Any]] = []
    unused_classes: list[dict[str, Any]] = []
    defs_by_name: dict[str, list[str]] = defaultdict(list)

    for sym in symbols:
        name = sym["name"]
        if sym["symbol_type"] in {"function", "method"}:
            defs_by_name[name].append(f"{sym['rel_path']}:{sym['start_line']}")
            if (
                name not in referenced_names
                and not name.startswith("__")
                and not name.startswith("test_")
                and name != "main"
            ):
                unused_funcs.append(sym)
        elif sym["symbol_type"] == "class":
            defs_by_name[name].append(f"{sym['rel_path']}:{sym['start_line']}")
            if name not in referenced_names and not name.endswith("Error"):
                unused_classes.append(sym)

    # Heuristic unused imports (Python exact import targets whose leaf name is never referenced in that file).
    refs_by_file: dict[str, set[str]] = defaultdict(set)
    for rel in relations:
        if rel["relation_type"] in {"calls", "references", "inherits"}:
            refs_by_file[rel["rel_path"]].add(rel["target_name"])
    unused_imports = []
    for imp in imports:
        if imp["language"] != "python" or imp["import_kind"] != "import":
            continue
        leaf = imp["raw_target"].split(".")[0]
        if leaf not in refs_by_file.get(imp["rel_path"], set()):
            unused_imports.append(imp)

    unreferenced_modules = sorted(
        f["rel_path"]
        for f in files
        if f["rel_path"] not in imported_targets
        and Path(f["rel_path"]).name.casefold() not in entry_names
        and not Path(f["rel_path"]).name.startswith("test_")
        and f["language"] in {"python", "javascript", "typescript", "c", "cpp", "java"}
    )

    duplicates = tuple(
        sorted((name, tuple(locs)) for name, locs in defs_by_name.items() if len(locs) > 1 and not name.startswith("__"))
    )

    return UnusedReport(
        unused_functions=tuple(unused_funcs),
        unused_classes=tuple(unused_classes),
        unused_imports=tuple(unused_imports),
        unreferenced_modules=tuple(unreferenced_modules),
        duplicate_symbols=duplicates,
    )


def build_architecture_summary(index_store: ProjectIndexStore, project_id: str) -> dict[str, Any]:
    """Generate a grounded, local-only architecture summary from the project index."""
    status = index_store.status_summary(project_id)
    files = index_store.list_files(project_id)
    symbols = index_store.list_all_symbols(project_id)
    dep_report = analyze_dependencies(index_store, project_id)
    unused = analyze_unused_code(index_store, project_id)

    entry_points = [
        f["rel_path"]
        for f in files
        if Path(f["rel_path"]).name.casefold() in {"main.py", "__main__.py", "app.py", "index.js", "index.ts", "main.c", "main.cpp", "main.java"}
    ]
    major_modules = sorted(
        (
            {
                "rel_path": f["rel_path"],
                "language": f["language"],
                "lines": f["line_count"],
                "analysis_mode": f["analysis_mode"],
            }
            for f in files
        ),
        key=lambda x: (-x["lines"], x["rel_path"]),
    )[:15]
    key_symbols = [
        {
            "name": s["name"],
            "type": s["symbol_type"],
            "location": f"{s['rel_path']}:{s['start_line']}",
            "language": s["language"],
        }
        for s in symbols
        if s["symbol_type"] in {"class", "interface", "struct", "component", "table"}
    ][:25]

    warnings: list[str] = []
    if dep_report["circular_dependencies"]:
        warnings.append(f"{len(dep_report['circular_dependencies'])} circular import cycle(s) detected.")
    if unused.duplicate_symbols:
        warnings.append(f"{len(unused.duplicate_symbols)} duplicate symbol name(s) found across files.")
    parse_errors = [f["rel_path"] for f in files if f.get("parse_error")]
    if parse_errors:
        warnings.append(f"{len(parse_errors)} file(s) had parse errors: {', '.join(parse_errors[:5])}.")

    return {
        "status": status,
        "entry_points": entry_points,
        "major_modules": major_modules,
        "key_symbols": key_symbols,
        "dependencies": dep_report,
        "warnings": warnings,
    }


def answer_project_question(
    memory_manager: MemoryManager,
    project_root: str | os.PathLike[str],
    question: str,
    *,
    embedding_provider: EmbeddingProvider | None = None,
) -> dict[str, Any]:
    """Answer a project question grounded strictly in indexed symbols, files, and optional semantic hits."""
    project = memory_manager.store.get_project_by_root(project_root)
    if project is None:
        return {
            "grounded": False,
            "answer": "Project is not indexed yet. Run `project index` first.",
            "references": [],
        }

    index_store = ProjectIndexStore(memory_manager.store)
    q = question.casefold()
    references: list[str] = []

    if "circular" in q or "cycle" in q:
        cycles = find_circular_dependencies(index_store, project.id)
        if not cycles:
            return {"grounded": True, "answer": "No circular import dependencies were detected in resolved internal imports.", "references": []}
        lines = []
        for cyc in cycles:
            lines.append(" -> ".join(cyc.modules))
            for src, _dst, ln in cyc.edges:
                references.append(f"{src}:{ln}")
        return {"grounded": True, "answer": "Circular dependencies detected:\n" + "\n".join(f"- {l}" for l in lines), "references": sorted(set(references))}

    if "unused" in q:
        report = analyze_unused_code(index_store, project.id)
        parts = [
            f"Candidate unused functions: {len(report.unused_functions)}",
            f"Candidate unused classes: {len(report.unused_classes)}",
            f"Candidate unused imports: {len(report.unused_imports)}",
            f"Unreferenced modules: {len(report.unreferenced_modules)}",
            report.disclaimer,
        ]
        references = [f"{s['rel_path']}:{s['start_line']}" for s in report.unused_functions[:10]]
        return {"grounded": True, "answer": "\n".join(parts), "references": references}

    if "architecture" in q or "overview" in q or "start" in q:
        arch = build_architecture_summary(index_store, project.id)
        entry = ", ".join(arch["entry_points"]) or "none detected"
        langs = ", ".join(f"{k}: {v}" for k, v in arch["status"]["languages"].items()) or "none"
        answer = (
            f"Project files: {arch['status']['file_count']} ({langs})\n"
            f"Symbols: {arch['status']['symbol_count']}, Imports: {arch['status']['import_count']}, Relations: {arch['status']['relation_count']}\n"
            f"Entry points: {entry}"
        )
        references = [m["rel_path"] for m in arch["major_modules"][:10]]
        return {"grounded": True, "answer": answer, "references": references}

    # Keyword symbol lookup + optional Phase 2 semantic retrieval.
    keywords = [tok for tok in q.replace("?", "").replace(".", "").split() if len(tok) >= 3 and tok not in {"where", "the", "and", "for", "how", "what", "which", "does", "this", "project", "find", "show", "implemented", "function", "class", "handles"}]
    matched_symbols: list[dict[str, Any]] = []
    for kw in keywords[:5]:
        matched_symbols.extend(index_store.find_symbols(project.id, kw, limit=10))
    dedup: dict[tuple[str, int, str], dict[str, Any]] = {}
    for sym in matched_symbols:
        dedup[(sym["rel_path"], int(sym["start_line"]), sym["name"])] = sym
    ordered = list(dedup.values())[:10]

    semantic_hits = []
    if embedding_provider is not None:
        indexer = ProjectIndexer(memory_manager, index_store=index_store)
        semantic_hits = indexer.semantic_search(project_root, question, embedding_provider, top_k=5)

    if not ordered and not semantic_hits:
        return {
            "grounded": False,
            "answer": "No matching symbols or indexed code chunks were found. Try `project index` or rephrase with a symbol/module name.",
            "references": [],
        }

    lines: list[str] = []
    for sym in ordered:
        ref = f"{sym['rel_path']}:{sym['start_line']}"
        references.append(ref)
        lines.append(f"- [{sym['language']} {sym['symbol_type']}] {sym['name']} at {ref}")
    for hit in semantic_hits:
        meta = hit.record.metadata
        ref = f"{meta.get('path', '')}:{meta.get('start_line', 1)}"
        references.append(ref)
        lines.append(f"- [semantic {hit.score:.3f}] {meta.get('symbol') or meta.get('path')} at {ref}")

    return {
        "grounded": True,
        "answer": "Grounded matches from the project index:\n" + "\n".join(lines),
        "references": sorted(set(references)),
    }
