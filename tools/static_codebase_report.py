#!/usr/bin/env python3
"""Deterministic, no-API-key repository structure report.

This is static analysis, not the AI-powered Understand Anything multi-agent pipeline.
It inventories source files, extracts common declarations/imports heuristically,
and writes JSON + Markdown reports for GitHub Actions artifacts.
"""
from __future__ import annotations
import json, re
from collections import Counter
from pathlib import Path

ROOT = Path.cwd()
OUT = ROOT / "reports" / "static-analysis"
SKIP_DIRS = {".git", ".ua", ".understand-anything", ".build", "DerivedData", "node_modules",
             "Pods", "build", "dist", "vendor", ".venv", "__pycache__", "Patches", "Assets.xcassets"}
SKIP_NAMES = {".env", ".env.local", ".env.production", "secrets.json", "credentials.json"}
EXTS = {".swift", ".m", ".mm", ".h", ".c", ".cc", ".cpp", ".py", ".js", ".jsx", ".ts",
        ".tsx", ".json", ".yml", ".yaml", ".toml", ".sh", ".html", ".css", ".md"}
DECL = re.compile(r"^\\s*(?:(?:public|private|internal|fileprivate|open|static|final|async|export|default|abstract|class|func|struct|enum|protocol|typealias|interface)\\s+)*?(class|struct|enum|protocol|interface|function|func|def|const|let|var|type)\\s+([A-Za-z_$][\\w$]*)", re.M)
IMPORT = re.compile(r"^\\s*(?:import\\s+(?:\\w+\\s+from\\s+)?[\\"']?([\\w./@-]+)|from\\s+[\\"']([^\\"']+)[\\"']\\s+import|#include\\s+[<\\\"']([^>\\\"']+))", re.M)

files, languages, symbols, imports = [], Counter(), [], []
for p in ROOT.rglob("*"):
    if not p.is_file() or p.suffix.lower() not in EXTS or p.name in SKIP_NAMES:
        continue
    rel = p.relative_to(ROOT)
    if any(part in SKIP_DIRS or part.startswith(".") and part not in {".github"} for part in rel.parts[:-1]):
        continue
    try:
        raw = p.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        continue
    lang = p.suffix.lower()
    languages[lang] += 1
    files.append({"path": str(rel), "extension": lang, "lines": raw.count("\\n") + (1 if raw else 0), "bytes": p.stat().st_size})
    for kind, name in DECL.findall(raw):
        symbols.append({"file": str(rel), "kind": kind, "name": name})
    for a, b, c in IMPORT.findall(raw):
        imports.append({"file": str(rel), "module": a or b or c})

files.sort(key=lambda x: x["path"])
symbols.sort(key=lambda x: (x["file"], x["name"]))
imports.sort(key=lambda x: (x["file"], x["module"]))
data = {"repository": ROOT.name, "file_count": len(files), "symbol_count": len(symbols),
        "import_count": len(imports), "languages": dict(languages.most_common()),
        "files": files, "symbols": symbols, "imports": imports}
OUT.mkdir(parents=True, exist_ok=True)
(OUT / "codebase-map.json").write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\\n", encoding="utf-8")
lines = ["# Static codebase analysis", "", f"- Repository: **{ROOT.name}**",
         f"- Source/config/documentation files indexed: **{len(files)}**",
         f"- Heuristically extracted declarations: **{len(symbols)}**",
         f"- Heuristically extracted imports/includes: **{len(imports)}**", "",
         "> Deterministic, no-API-key report. This is not the AI-generated Understand Anything knowledge graph.", "",
         "## File types", "", "| Extension | Files |", "|---|---:|"]
lines += [f"| `{k}` | {v} |" for k, v in languages.most_common()]
lines += ["", "## Largest source files", "", "| File | Lines | Bytes |", "|---|---:|---:|"]
lines += [f"| `{x['path']}` | {x['lines']} | {x['bytes']} |" for x in sorted(files, key=lambda x: x["lines"], reverse=True)[:30]]
lines += ["", "## Declarations (first 300)", ""]
lines += [f"- `{x['file']}` — **{x['kind']}** `{x['name']}`" for x in symbols[:300]]
lines += ["", "## Imports/includes (first 300)", ""]
lines += [f"- `{x['file']}` → `{x['module']}`" for x in imports[:300]]
(OUT / "report.md").write_text("\\n".join(lines) + "\\n", encoding="utf-8")
print(f"Static analysis complete: {len(files)} files, {len(symbols)} declarations, {len(imports)} imports")
