"""Extensible multi-language source and manifest parsers for project intelligence."""

from __future__ import annotations

import ast
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable


PARSER_VERSION = "1.0"


@dataclass(frozen=True)
class ParsedSymbol:
    name: str
    symbol_type: str  # class, function, method, variable, interface, struct, namespace, type, component, table, selector, element
    start_line: int
    end_line: int
    parent_symbol: str = ""
    signature: str = ""


@dataclass(frozen=True)
class ParsedImport:
    raw_target: str
    line_number: int
    import_kind: str  # import, from_import, include, require, package, link, sql_ref
    confidence: str = "exact"  # exact | heuristic


@dataclass(frozen=True)
class ParsedRelation:
    source_symbol: str
    target_name: str
    relation_type: str  # inherits, calls, references, imports, queries_table
    line_number: int
    confidence: str = "heuristic"  # exact | heuristic


@dataclass(frozen=True)
class ParsedFile:
    language: str
    analysis_mode: str  # ast | structural_heuristic
    line_count: int
    symbols: tuple[ParsedSymbol, ...] = ()
    imports: tuple[ParsedImport, ...] = ()
    relations: tuple[ParsedRelation, ...] = ()
    parse_error: str = ""
    unsupported_notes: tuple[str, ...] = field(default_factory=tuple)


@runtime_checkable
class LanguageParser(Protocol):
    languages: frozenset[str]
    analysis_mode: str

    def parse(self, content: str, *, rel_path: str, language: str) -> ParsedFile:
        """Extract symbols, imports, and relationships from source text."""


def _strip_c_comments_preserve_lines(text: str, *, allow_hash_comment: bool = False) -> str:
    """Replace comments with spaces while keeping line numbers identical."""
    chars = list(text)
    n = len(chars)
    i = 0
    in_string: str | None = None
    while i < n:
        ch = chars[i]
        nxt = chars[i + 1] if i + 1 < n else ""
        if in_string is not None:
            if ch == "\\":
                i += 2
                continue
            if ch == in_string:
                in_string = None
            i += 1
            continue
        if ch in {'"', "'", "`"}:
            in_string = ch
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and chars[i] != "\n":
                chars[i] = " "
                i += 1
            continue
        if ch == "/" and nxt == "*":
            chars[i] = " "
            chars[i + 1] = " "
            i += 2
            while i < n:
                if chars[i] == "*" and i + 1 < n and chars[i + 1] == "/":
                    chars[i] = " "
                    chars[i + 1] = " "
                    i += 2
                    break
                if chars[i] != "\n":
                    chars[i] = " "
                i += 1
            continue
        if allow_hash_comment and ch == "#":
            while i < n and chars[i] != "\n":
                chars[i] = " "
                i += 1
            continue
        i += 1
    return "".join(chars)


def _strip_sql_comments_preserve_lines(text: str) -> str:
    text = re.sub(r"--[^\n]*", lambda m: " " * len(m.group(0)), text)
    return re.sub(
        r"/\*[\s\S]*?\*/",
        lambda m: "".join("\n" if c == "\n" else " " for c in m.group(0)),
        text,
    )


def _find_block_end_line(lines: list[str], start_idx: int) -> int:
    """Find closing brace line starting from start_idx (0-based), returning 1-based line."""
    depth = 0
    seen_open = False
    for idx in range(start_idx, len(lines)):
        line = lines[idx]
        for ch in line:
            if ch == "{":
                depth += 1
                seen_open = True
            elif ch == "}":
                depth -= 1
                if seen_open and depth <= 0:
                    return idx + 1
    return start_idx + 1


def _line_number_at(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


class PythonAstParser:
    """Exact static analysis for Python using standard-library ast."""

    languages = frozenset({"python"})
    analysis_mode = "ast"

    def parse(self, content: str, *, rel_path: str, language: str = "python") -> ParsedFile:
        line_count = content.count("\n") + (1 if content else 0)
        try:
            tree = ast.parse(content, filename=rel_path)
        except SyntaxError as exc:
            return ParsedFile(
                language="python",
                analysis_mode="ast",
                line_count=line_count,
                parse_error=f"SyntaxError at line {exc.lineno or 0}",
            )

        symbols: list[ParsedSymbol] = []
        imports: list[ParsedImport] = []
        relations: list[ParsedRelation] = []

        def _visit_calls(node: ast.AST, owner: str) -> None:
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    target = ""
                    if isinstance(child.func, ast.Name):
                        target = child.func.id
                    elif isinstance(child.func, ast.Attribute):
                        target = child.func.attr
                    if target:
                        relations.append(
                            ParsedRelation(
                                source_symbol=owner,
                                target_name=target,
                                relation_type="calls",
                                line_number=getattr(child, "lineno", 1),
                                confidence="exact" if isinstance(child.func, ast.Name) else "heuristic",
                            )
                        )
                elif isinstance(child, ast.Name) and isinstance(child.ctx, ast.Load):
                    if owner == "<module>":
                        relations.append(
                            ParsedRelation(
                                source_symbol=owner,
                                target_name=child.id,
                                relation_type="references",
                                line_number=getattr(child, "lineno", 1),
                                confidence="heuristic",
                            )
                        )

        def _visit_block(body: list[ast.stmt], parent: str = "") -> None:
            for stmt in body:
                if isinstance(stmt, ast.Import):
                    for alias in stmt.names:
                        imports.append(ParsedImport(alias.name, stmt.lineno, "import", "exact"))
                        relations.append(
                            ParsedRelation(parent or "<module>", alias.name, "imports", stmt.lineno, "exact")
                        )
                elif isinstance(stmt, ast.ImportFrom):
                    prefix = "." * stmt.level
                    mod = f"{prefix}{stmt.module or ''}"
                    if stmt.module or stmt.level:
                        imports.append(ParsedImport(mod, stmt.lineno, "from_import", "exact"))
                        relations.append(
                            ParsedRelation(parent or "<module>", mod, "imports", stmt.lineno, "exact")
                        )
                    for alias in stmt.names:
                        if alias.name != "*":
                            full = f"{mod}.{alias.name}" if stmt.module else f"{prefix}{alias.name}"
                            relations.append(
                                ParsedRelation(parent or "<module>", alias.name, "references", stmt.lineno, "heuristic")
                            )
                            if not stmt.module and stmt.level:
                                imports.append(ParsedImport(full, stmt.lineno, "from_import", "exact"))
                elif isinstance(stmt, ast.ClassDef):
                    qual = f"{parent}.{stmt.name}" if parent else stmt.name
                    bases = [ast.unparse(base) for base in stmt.bases] if stmt.bases else []
                    sig = f"class {stmt.name}({', '.join(bases)})" if bases else f"class {stmt.name}"
                    symbols.append(
                        ParsedSymbol(
                            name=stmt.name,
                            symbol_type="class",
                            start_line=stmt.lineno,
                            end_line=getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                            parent_symbol=parent,
                            signature=sig[:200],
                        )
                    )
                    for base in stmt.bases:
                        base_name = base.id if isinstance(base, ast.Name) else ast.unparse(base)
                        relations.append(ParsedRelation(qual, base_name, "inherits", stmt.lineno, "exact"))
                    _visit_block(stmt.body, parent=qual)
                elif isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    kind = "method" if parent else "function"
                    qual = f"{parent}.{stmt.name}" if parent else stmt.name
                    args_str = ", ".join(arg.arg for arg in stmt.args.args)
                    prefix = "async def" if isinstance(stmt, ast.AsyncFunctionDef) else "def"
                    symbols.append(
                        ParsedSymbol(
                            name=stmt.name,
                            symbol_type=kind,
                            start_line=stmt.lineno,
                            end_line=getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                            parent_symbol=parent,
                            signature=f"{prefix} {stmt.name}({args_str})"[:200],
                        )
                    )
                    for sub in stmt.body:
                        _visit_calls(sub, qual)
                    _visit_block(stmt.body, parent=qual)
                elif not parent and isinstance(stmt, ast.Assign):
                    for target in stmt.targets:
                        if isinstance(target, ast.Name):
                            symbols.append(
                                ParsedSymbol(
                                    name=target.id,
                                    symbol_type="variable",
                                    start_line=stmt.lineno,
                                    end_line=getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                                    signature=target.id,
                                )
                            )
                    _visit_calls(stmt.value, "<module>")
                elif not parent and isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                    symbols.append(
                        ParsedSymbol(
                            name=stmt.target.id,
                            symbol_type="variable",
                            start_line=stmt.lineno,
                            end_line=getattr(stmt, "end_lineno", stmt.lineno) or stmt.lineno,
                            signature=stmt.target.id,
                        )
                    )
                    if stmt.value is not None:
                        _visit_calls(stmt.value, "<module>")
                elif not parent:
                    _visit_calls(stmt, "<module>")

        _visit_block(tree.body)
        return ParsedFile(
            language="python",
            analysis_mode="ast",
            line_count=line_count,
            symbols=tuple(symbols),
            imports=tuple(imports),
            relations=tuple(relations),
            unsupported_notes=("Dynamic imports (importlib/exec) and runtime reflection are not resolved statically.",),
        )


class CLikeParser:
    """Comment-aware structural parser for C and C++."""

    languages = frozenset({"c", "cpp"})
    analysis_mode = "structural_heuristic"

    _INCLUDE_RE = re.compile(r'^\s*#\s*include\s*[<"]([^>"]+)[>"]', re.MULTILINE)
    _NAMESPACE_RE = re.compile(r"\bnamespace\s+([A-Za-z_]\w*)\s*\{")
    _CLASS_STRUCT_RE = re.compile(
        r"\b(class|struct)\s+([A-Za-z_]\w*)(?:\s*:\s*(?:public|protected|private)?\s*([A-Za-z_][\w:]*))?\s*\{"
    )
    _FUNC_RE = re.compile(
        r"^[ \t]*(?:[\w:*&<>]+[ \t]+)+([A-Za-z_]\w*)[ \t]*\(([^;{}]*)\)[ \t]*(?:const[ \t]*)?\{",
        re.MULTILINE,
    )
    _CONTROL_WORDS = frozenset({"if", "for", "while", "switch", "catch", "else", "do"})

    def parse(self, content: str, *, rel_path: str, language: str) -> ParsedFile:
        line_count = content.count("\n") + (1 if content else 0)
        cleaned = _strip_c_comments_preserve_lines(content)
        lines = cleaned.splitlines()
        symbols: list[ParsedSymbol] = []
        imports: list[ParsedImport] = []
        relations: list[ParsedRelation] = []

        for m in self._INCLUDE_RE.finditer(content):
            ln = _line_number_at(content, m.start())
            target = m.group(1).strip()
            imports.append(ParsedImport(target, ln, "include", "exact"))
            relations.append(ParsedRelation("<file>", target, "imports", ln, "exact"))

        if language == "cpp":
            for m in self._NAMESPACE_RE.finditer(cleaned):
                ln = _line_number_at(cleaned, m.start())
                end = _find_block_end_line(lines, ln - 1)
                symbols.append(ParsedSymbol(m.group(1), "namespace", ln, end, signature=f"namespace {m.group(1)}"))

        for m in self._CLASS_STRUCT_RE.finditer(cleaned):
            kind, name, base = m.group(1), m.group(2), m.group(3)
            ln = _line_number_at(cleaned, m.start())
            end = _find_block_end_line(lines, ln - 1)
            symbols.append(ParsedSymbol(name, kind, ln, end, signature=f"{kind} {name}"))
            if base:
                relations.append(ParsedRelation(name, base, "inherits", ln, "heuristic"))

        for m in self._FUNC_RE.finditer(cleaned):
            name = m.group(1)
            if name in self._CONTROL_WORDS:
                continue
            ln = _line_number_at(cleaned, m.start())
            end = _find_block_end_line(lines, ln - 1)
            symbols.append(ParsedSymbol(name, "function", ln, end, signature=f"{name}({m.group(2).strip()})"[:160]))

        return ParsedFile(
            language=language,
            analysis_mode="structural_heuristic",
            line_count=line_count,
            symbols=tuple(symbols),
            imports=tuple(imports),
            relations=tuple(relations),
            unsupported_notes=("Preprocessor macros, templates, and overload resolution are not expanded.",),
        )


class JavaParser:
    """Comment-aware structural parser for Java."""

    languages = frozenset({"java"})
    analysis_mode = "structural_heuristic"

    _PACKAGE_RE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.MULTILINE)
    _IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([\w.*]+)\s*;", re.MULTILINE)
    _TYPE_RE = re.compile(
        r"\b(class|interface|enum)\s+([A-Za-z_]\w*)(?:\s+extends\s+([A-Za-z_][\w.]*))?(?:\s+implements\s+([A-Za-z_][\w.,\s]*))?\s*\{"
    )
    _METHOD_RE = re.compile(
        r"^[ \t]*(?:public|protected|private|static|final|abstract|synchronized|[ \t])*[\w<>\[\]]+[ \t]+([A-Za-z_]\w*)[ \t]*\(([^;{}]*)\)[ \t]*(?:throws[ \t]+[\w., \t]+)?\{",
        re.MULTILINE,
    )
    _CONTROL_WORDS = frozenset({"if", "for", "while", "switch", "catch", "try", "synchronized"})

    def parse(self, content: str, *, rel_path: str, language: str = "java") -> ParsedFile:
        line_count = content.count("\n") + (1 if content else 0)
        cleaned = _strip_c_comments_preserve_lines(content)
        lines = cleaned.splitlines()
        symbols: list[ParsedSymbol] = []
        imports: list[ParsedImport] = []
        relations: list[ParsedRelation] = []

        for m in self._PACKAGE_RE.finditer(cleaned):
            ln = _line_number_at(cleaned, m.start())
            imports.append(ParsedImport(m.group(1), ln, "package", "exact"))
        for m in self._IMPORT_RE.finditer(cleaned):
            ln = _line_number_at(cleaned, m.start())
            imports.append(ParsedImport(m.group(1), ln, "import", "exact"))
            relations.append(ParsedRelation("<file>", m.group(1), "imports", ln, "exact"))

        type_spans: list[tuple[str, int, int]] = []
        for m in self._TYPE_RE.finditer(cleaned):
            kind, name, ext, impl = m.group(1), m.group(2), m.group(3), m.group(4)
            ln = _line_number_at(cleaned, m.start())
            end = _find_block_end_line(lines, ln - 1)
            type_spans.append((name, ln, end))
            symbols.append(ParsedSymbol(name, kind, ln, end, signature=f"{kind} {name}"))
            if ext:
                relations.append(ParsedRelation(name, ext, "inherits", ln, "heuristic"))
            if impl:
                for iface in impl.split(","):
                    cleaned_iface = iface.strip()
                    if cleaned_iface:
                        relations.append(ParsedRelation(name, cleaned_iface, "inherits", ln, "heuristic"))

        for m in self._METHOD_RE.finditer(cleaned):
            name = m.group(1)
            if name in self._CONTROL_WORDS:
                continue
            ln = _line_number_at(cleaned, m.start())
            end = _find_block_end_line(lines, ln - 1)
            parent = next((t_name for t_name, s, e in type_spans if s <= ln <= e), "")
            symbols.append(
                ParsedSymbol(name, "method" if parent else "function", ln, end, parent_symbol=parent, signature=f"{name}({m.group(2).strip()})"[:160])
            )

        return ParsedFile(
            language="java",
            analysis_mode="structural_heuristic",
            line_count=line_count,
            symbols=tuple(symbols),
            imports=tuple(imports),
            relations=tuple(relations),
            unsupported_notes=("Full Java type resolution, generics, and annotation processors are not evaluated.",),
        )


class JsTsParser:
    """Comment-aware structural parser for JavaScript and TypeScript."""

    languages = frozenset({"javascript", "typescript"})
    analysis_mode = "structural_heuristic"

    _IMPORT_RE = re.compile(
        r"""\bimport\s+(?:type\s+)?(?:[\s\S]{0,200}?\s+from\s+)?["']([^"']+)["']"""
    )
    _REQUIRE_RE = re.compile(r"""\brequire\(\s*["']([^"']+)["']\s*\)""")
    _CLASS_RE = re.compile(r"\b(?:export\s+)?(?:default\s+)?class\s+([A-Za-z_]\w*)(?:\s+extends\s+([A-Za-z_][\w.]*))?\s*\{")
    _IFACE_TYPE_RE = re.compile(r"\b(?:export\s+)?(interface|type)\s+([A-Za-z_]\w*)\b")
    _FUNC_RE = re.compile(r"\b(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_]\w*)\s*\(([^)]*)\)")
    _ARROW_RE = re.compile(
        r"\b(?:export\s+)?(?:const|let|var)\s+([A-Za-z_]\w*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_]\w*)\s*=>"
    )

    def parse(self, content: str, *, rel_path: str, language: str) -> ParsedFile:
        line_count = content.count("\n") + (1 if content else 0)
        cleaned = _strip_c_comments_preserve_lines(content)
        lines = cleaned.splitlines()
        symbols: list[ParsedSymbol] = []
        imports: list[ParsedImport] = []
        relations: list[ParsedRelation] = []

        for m in self._IMPORT_RE.finditer(cleaned):
            ln = _line_number_at(cleaned, m.start())
            target = m.group(1).strip()
            imports.append(ParsedImport(target, ln, "import", "exact"))
            relations.append(ParsedRelation("<module>", target, "imports", ln, "exact"))
        for m in self._REQUIRE_RE.finditer(cleaned):
            ln = _line_number_at(cleaned, m.start())
            target = m.group(1).strip()
            imports.append(ParsedImport(target, ln, "require", "exact"))
            relations.append(ParsedRelation("<module>", target, "imports", ln, "exact"))

        for m in self._CLASS_RE.finditer(cleaned):
            name, base = m.group(1), m.group(2)
            ln = _line_number_at(cleaned, m.start())
            end = _find_block_end_line(lines, ln - 1)
            symbols.append(ParsedSymbol(name, "class", ln, end, signature=f"class {name}"))
            if base:
                relations.append(ParsedRelation(name, base, "inherits", ln, "heuristic"))

        if language == "typescript":
            for m in self._IFACE_TYPE_RE.finditer(cleaned):
                kind, name = m.group(1), m.group(2)
                ln = _line_number_at(cleaned, m.start())
                end = _find_block_end_line(lines, ln - 1) if kind == "interface" else ln
                symbols.append(ParsedSymbol(name, kind, ln, end, signature=f"{kind} {name}"))

        for m in self._FUNC_RE.finditer(cleaned):
            name = m.group(1)
            ln = _line_number_at(cleaned, m.start())
            end = _find_block_end_line(lines, ln - 1)
            kind = "component" if name[:1].isupper() and rel_path.casefold().endswith((".jsx", ".tsx")) else "function"
            symbols.append(ParsedSymbol(name, kind, ln, end, signature=f"function {name}({m.group(2).strip()})"[:160]))

        for m in self._ARROW_RE.finditer(cleaned):
            name = m.group(1)
            ln = _line_number_at(cleaned, m.start())
            kind = "component" if name[:1].isupper() and rel_path.casefold().endswith((".jsx", ".tsx")) else "function"
            symbols.append(ParsedSymbol(name, kind, ln, ln, signature=f"const {name} = (...) =>"))

        return ParsedFile(
            language=language,
            analysis_mode="structural_heuristic",
            line_count=line_count,
            symbols=tuple(symbols),
            imports=tuple(imports),
            relations=tuple(relations),
            unsupported_notes=("Dynamic import(), re-export barrel resolution, and JSX prop graphs are heuristic only.",),
        )


class HtmlParser:
    """Structural HTML link/script/id extraction."""

    languages = frozenset({"html"})
    analysis_mode = "structural_heuristic"

    _SCRIPT_RE = re.compile(r"""<script\b[^>]*\bsrc=["']([^"']+)["']""", re.IGNORECASE)
    _LINK_RE = re.compile(r"""<link\b[^>]*\bhref=["']([^"']+)["']""", re.IGNORECASE)
    _ID_RE = re.compile(r"""\bid=["']([A-Za-z_][\w:-]*)["']""")

    def parse(self, content: str, *, rel_path: str, language: str = "html") -> ParsedFile:
        line_count = content.count("\n") + (1 if content else 0)
        symbols: list[ParsedSymbol] = []
        imports: list[ParsedImport] = []
        relations: list[ParsedRelation] = []
        for m in self._SCRIPT_RE.finditer(content):
            ln = _line_number_at(content, m.start())
            imports.append(ParsedImport(m.group(1), ln, "link", "exact"))
            relations.append(ParsedRelation("<document>", m.group(1), "imports", ln, "exact"))
        for m in self._LINK_RE.finditer(content):
            ln = _line_number_at(content, m.start())
            imports.append(ParsedImport(m.group(1), ln, "link", "exact"))
        for m in self._ID_RE.finditer(content):
            ln = _line_number_at(content, m.start())
            symbols.append(ParsedSymbol(f"#{m.group(1)}", "element", ln, ln, signature=f"id={m.group(1)}"))
        return ParsedFile(language="html", analysis_mode="structural_heuristic", line_count=line_count, symbols=tuple(symbols), imports=tuple(imports), relations=tuple(relations))


class CssParser:
    """Structural CSS @import and selector extraction."""

    languages = frozenset({"css"})
    analysis_mode = "structural_heuristic"

    _IMPORT_RE = re.compile(r"""@import\s+(?:url\(\s*)?["']?([^"');\s]+)""", re.IGNORECASE)
    _SELECTOR_RE = re.compile(r"^\s*([.#A-Za-z][^{};@/\n]{0,80}?)\s*\{", re.MULTILINE)

    def parse(self, content: str, *, rel_path: str, language: str = "css") -> ParsedFile:
        line_count = content.count("\n") + (1 if content else 0)
        cleaned = _strip_c_comments_preserve_lines(content)
        lines = cleaned.splitlines()
        symbols: list[ParsedSymbol] = []
        imports: list[ParsedImport] = []
        for m in self._IMPORT_RE.finditer(cleaned):
            ln = _line_number_at(cleaned, m.start())
            imports.append(ParsedImport(m.group(1), ln, "import", "exact"))
        for m in self._SELECTOR_RE.finditer(cleaned):
            sel = " ".join(m.group(1).split())
            ln = _line_number_at(cleaned, m.start())
            end = _find_block_end_line(lines, ln - 1)
            symbols.append(ParsedSymbol(sel, "selector", ln, end, signature=sel))
        return ParsedFile(language="css", analysis_mode="structural_heuristic", line_count=line_count, symbols=tuple(symbols), imports=tuple(imports))


class SqlParser:
    """Structural SQL table, view, and query reference extraction."""

    languages = frozenset({"sql"})
    analysis_mode = "structural_heuristic"

    _CREATE_RE = re.compile(
        r"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP(?:ORARY)?\s+)?(TABLE|VIEW|INDEX|FUNCTION|PROCEDURE)\s+(?:IF\s+NOT\s+EXISTS\s+)?([`\"\[]?[\w.]+[`\"\]]?)",
        re.IGNORECASE,
    )
    _REF_RE = re.compile(r"\b(?:FROM|JOIN|INTO|UPDATE)\s+([`\"\[]?[\w.]+[`\"\]]?)", re.IGNORECASE)

    def parse(self, content: str, *, rel_path: str, language: str = "sql") -> ParsedFile:
        line_count = content.count("\n") + (1 if content else 0)
        cleaned = _strip_sql_comments_preserve_lines(content)
        symbols: list[ParsedSymbol] = []
        imports: list[ParsedImport] = []
        relations: list[ParsedRelation] = []
        for m in self._CREATE_RE.finditer(cleaned):
            kind = m.group(1).casefold()
            name = m.group(2).strip('`"[]')
            ln = _line_number_at(cleaned, m.start())
            sym_type = "table" if kind in {"table", "view"} else kind
            symbols.append(ParsedSymbol(name, sym_type, ln, ln, signature=f"CREATE {kind.upper()} {name}"))
        for m in self._REF_RE.finditer(cleaned):
            name = m.group(1).strip('`"[]')
            if name.casefold() in {"select", "values", "set"}:
                continue
            ln = _line_number_at(cleaned, m.start())
            imports.append(ParsedImport(name, ln, "sql_ref", "heuristic"))
            relations.append(ParsedRelation("<query>", name, "queries_table", ln, "heuristic"))
        return ParsedFile(language="sql", analysis_mode="structural_heuristic", line_count=line_count, symbols=tuple(symbols), imports=tuple(imports), relations=tuple(relations))


class ParserRegistry:
    """Extensible registry mapping language identifiers to parser adapters."""

    def __init__(self) -> None:
        self._parsers: dict[str, LanguageParser] = {}
        for parser in (
            PythonAstParser(),
            CLikeParser(),
            JavaParser(),
            JsTsParser(),
            HtmlParser(),
            CssParser(),
            SqlParser(),
        ):
            self.register(parser)

    def register(self, parser: LanguageParser) -> None:
        for lang in parser.languages:
            self._parsers[lang.casefold()] = parser

    def get(self, language: str) -> LanguageParser | None:
        return self._parsers.get(language.casefold())

    def supported_languages(self) -> tuple[str, ...]:
        return tuple(sorted(self._parsers))


def parse_manifest(manifest_type: str, content: str) -> list[str]:
    """Extract declared dependency names from common project manifests without executing code."""
    deps: list[str] = []
    kind = manifest_type.casefold()
    try:
        if kind == "requirements.txt":
            for raw in content.splitlines():
                line = raw.split("#", 1)[0].strip()
                if not line or line.startswith("-"):
                    continue
                name = re.split(r"[<>=!~;\[\s]", line, maxsplit=1)[0].strip()
                if name:
                    deps.append(name)
        elif kind == "pyproject.toml":
            data = tomllib.loads(content)
            proj = data.get("project", {}) if isinstance(data, dict) else {}
            for item in proj.get("dependencies", []) or []:
                if isinstance(item, str):
                    deps.append(re.split(r"[<>=!~;\[\s]", item, maxsplit=1)[0].strip())
        elif kind == "package.json":
            data = json.loads(content)
            if isinstance(data, dict):
                for section in ("dependencies", "devDependencies", "peerDependencies"):
                    blk = data.get(section, {})
                    if isinstance(blk, dict):
                        deps.extend(str(k) for k in blk)
        elif kind == "package-lock.json":
            data = json.loads(content)
            if isinstance(data, dict) and isinstance(data.get("packages"), dict):
                for pkg_key in data["packages"]:
                    if pkg_key.startswith("node_modules/"):
                        deps.append(pkg_key.split("node_modules/", 1)[1])
        elif kind == "pom.xml":
            root = ET.fromstring(content)
            for elem in root.iter():
                if elem.tag.endswith("dependency"):
                    gid = aid = ""
                    for child in elem:
                        if child.tag.endswith("groupId") and child.text:
                            gid = child.text.strip()
                        elif child.tag.endswith("artifactId") and child.text:
                            aid = child.text.strip()
                    if gid or aid:
                        deps.append(f"{gid}:{aid}".strip(":"))
        elif kind in {"build.gradle", "build.gradle.kts"}:
            for m in re.finditer(r"""(?:implementation|api|testImplementation|compileOnly)\s*\(?\s*["']([^"']+)["']""", content):
                deps.append(m.group(1))
        elif kind == "cmakelists.txt":
            for m in re.finditer(r"\bfind_package\s*\(\s*([A-Za-z0-9_+-]+)", content, re.IGNORECASE):
                deps.append(m.group(1))
    except (ValueError, json.JSONDecodeError, tomllib.TOMLDecodeError, ET.ParseError):
        return []
    return sorted(set(d for d in deps if d))
