"""Tool 1: Extract grounded API signatures, enums/macros, and defined symbols from target C projects."""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Set


@dataclass
class TargetContext:
    name: str
    version: str
    description: str
    required_includes: List[str]
    public_apis: List[str]
    public_api_names: Set[str]
    enums_and_macros: List[str]
    starter_driver: str
    starter_dict: str
    memory_ownership_hints: List[str]
    coverage_files: List[str]
    max_len: int


def get_defined_library_symbols(workspace_dir: Path) -> Set[str]:
    """Inspect compiled static archives (*.a) via nm to filter out #ifdef-disabled APIs."""
    symbols: Set[str] = set()
    archives = list(workspace_dir.glob("**/upstream/**/*.a")) + list(
        workspace_dir.glob("**/upstream/*.a")
    )
    for archive in archives:
        try:
            proc = subprocess.run(
                ["nm", "--defined-only", "-g", str(archive)],
                capture_output=True,
                text=True,
                check=False,
                timeout=15,
            )
            for line in proc.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 3 and parts[1] in {"T", "D", "R"}:
                    symbols.add(parts[2].lstrip("_"))
        except Exception:
            continue
    return symbols


def extract_c_declarations(header_path: Path, api_regex: re.Pattern[str], defined_symbols: Set[str]) -> tuple[List[str], Set[str]]:
    """Extract public C function prototypes matching api_regex and present in defined_symbols."""
    raw = header_path.read_text(encoding="utf-8", errors="ignore")
    no_comments = re.sub(r"/\*.*?\*/", " ", raw, flags=re.DOTALL)
    no_comments = re.sub(r"//[^\n]*", " ", no_comments)

    # Match XMLPUBFUN or __LA_DECL declarations up to semicolon
    matches = re.findall(r"(?:XMLPUBFUN|__LA_DECL)\s+[^;{}]+;", no_comments)
    results: List[str] = []
    names: Set[str] = set()
    seen: Set[str] = set()

    for decl in matches:
        clean = " ".join(decl.split())
        clean = re.sub(r"^(?:XMLPUBFUN|__LA_DECL)\s+", "", clean)
        clean = re.sub(r"\b(?:XMLCALL|__LA_DEPRECATED|__LA_PRINTF\([^)]*\))\b\s*", "", clean)
        # Extract function identifier right before '('
        fn_match = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", clean)
        if not fn_match:
            continue
        fn_name = fn_match.group(1)
        if not api_regex.search(fn_name):
            continue
        if defined_symbols and fn_name not in defined_symbols:
            continue
        if fn_name not in seen:
            seen.add(fn_name)
            names.add(fn_name)
            results.append(clean)
    return results, names


def extract_enums_and_macros(header_path: Path) -> List[str]:
    """Extract compact enum constants and key status/option macros."""
    raw = header_path.read_text(encoding="utf-8", errors="ignore")
    no_comments = re.sub(r"/\*.*?\*/", " ", raw, flags=re.DOTALL)
    snippets: List[str] = []

    for enum_match in re.finditer(r"typedef\s+enum\s*\{([^}]{10,2500})\}\s*([A-Za-z0-9_]+)\s*;", no_comments):
        enum_body = " ".join(enum_match.group(1).split())
        enum_name = enum_match.group(2)
        if any(k in enum_name.lower() for k in ("option", "type", "mode", "state", "properties", "severity")):
            snippets.append(f"enum {enum_name} {{ {enum_body[:500]} }};")

    macro_lines = []
    for line in no_comments.splitlines():
        line_s = line.strip()
        if re.match(r"^#define\s+(?:ARCHIVE_(?:OK|EOF|RETRY|WARN|FAILED|FATAL)|AE_IF[A-Z]+|XML_PARSE_[A-Z0-9_]+)\b", line_s):
            macro_lines.append(" ".join(line_s.split()))
    if macro_lines:
        snippets.append("\n".join(macro_lines[:35]))
    return snippets


def build_target_context(spec_path: Path, workspace_dir: Path) -> TargetContext:
    """Build complete grounded context for a target workspace."""
    spec: Dict[str, object] = json.loads(spec_path.read_text(encoding="utf-8"))
    defined_symbols = get_defined_library_symbols(workspace_dir)
    api_regex = re.compile(str(spec["api_filter_regex"]))

    all_apis: List[str] = []
    all_api_names: Set[str] = set()
    all_enums: List[str] = []

    for rel_hdr in spec["headers"]:  # type: ignore[index]
        hdr_path = workspace_dir / str(rel_hdr)
        if not hdr_path.is_file():
            continue
        apis, names = extract_c_declarations(hdr_path, api_regex, defined_symbols)
        for a in apis:
            if a not in all_apis:
                all_apis.append(a)
        all_api_names.update(names)
        all_enums.extend(extract_enums_and_macros(hdr_path))

    starter_driver_path = workspace_dir / "starter_backup" / "driver.c"
    if not starter_driver_path.is_file():
        starter_driver_path = workspace_dir / "fuzz" / "driver.c"
    starter_dict_path = workspace_dir / "starter_backup" / "target.dict"
    if not starter_dict_path.is_file():
        starter_dict_path = workspace_dir / "fuzz" / "target.dict"

    return TargetContext(
        name=str(spec["name"]),
        version=str(spec["version"]),
        description=str(spec["description"]),
        required_includes=[str(x) for x in spec["RequiredIncludes"]],  # type: ignore[index]
        public_apis=all_apis,
        public_api_names=all_api_names,
        enums_and_macros=all_enums,
        starter_driver=starter_driver_path.read_text(encoding="utf-8"),
        starter_dict=starter_dict_path.read_text(encoding="utf-8"),
        memory_ownership_hints=[str(x) for x in spec.get("memory_ownership_hints", [])],  # type: ignore[arg-type]
        coverage_files=[str(x) for x in spec["coverage_files"]],  # type: ignore[index]
        max_len=int(spec.get("max_len", 4096)),  # type: ignore[arg-type]
    )
