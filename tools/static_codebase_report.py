#!/usr/bin/env python3
"""Deterministic, no-API-key codebase inventory and lightweight knowledge graph.

This provides a local structural graph inspired by codebase-understanding tools.
It is not the AI-powered Understand Anything multi-agent pipeline.
"""
from __future__ import annotations
import json, re
from collections import Counter
from pathlib import Path

ROOT = Path.cwd()
OUT = ROOT / "reports" / "static-analysis"
SKIP_DIRS = {".git", ".ua", ".understand-anything", ".build", "DerivedData", "node_modules",
             "Pods", "build", "dist", "vendor", ".venv", "__pycache__", "Patches",
             "Assets.xcassets", "reports"}
SKIP_NAMES = {".env", ".env.local", ".env.production", "secrets.json", "credentials.json"}
EXTS = {".swift", ".m", ".mm", ".h", ".c", ".cc", ".cpp", ".py", ".js", ".jsx", ".ts",
        ".tsx", ".json", ".yml", ".yaml", ".toml", ".sh", ".html", ".css", ".md"}
DECL = re.compile(r"^\\s*(?:(?:public|private|internal|fileprivate|open|static|final|async|export|default|abstract|class|func|struct|enum|protocol|typealias|interface)\\s+)*?(class|struct|enum|protocol|interface|function|func|def|const|let|var|type)\\s+([A-Za-z_$][\\w$]*)", re.M)
IMPORT = re.compile(r"^\\s*(?:import\\s+([A-Za-z0-9_./@-]+)|from\\s+([A-Za-z0-9_./@-]+)\\s+import)", re.M)

files, languages, symbols, imports = [], Counter(), [], []
for p in ROOT.rglob("*"):
    if not p.is_file() or p.suffix.lower() not in EXTS or p.name in SKIP_NAMES:
        continue
    rel = p.relative_to(ROOT)
    if any(part in SKIP_DIRS or (part.startswith(".") and part not in {".github"}) for part in rel.parts[:-1]):
        continue
    try:
        raw = p.read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        continue
    ext = p.suffix.lower()
    languages[ext] += 1
    files.append({"path": str(rel), "extension": ext, "lines": raw.count("\\n") + (1 if raw else 0), "bytes": p.stat().st_size})
    for kind, name in DECL.findall(raw):
        symbols.append({"file": str(rel), "kind": kind, "name": name})
    for a, b in IMPORT.findall(raw):
        imports.append({"file": str(rel), "module": a or b})

files.sort(key=lambda x: x["path"])
symbols.sort(key=lambda x: (x["file"], x["name"]))
imports.sort(key=lambda x: (x["file"], x["module"]))

# Explicitly label inferred relationships; imports are not resolved to source files.
nodes = [{"id": "file:" + x["path"], "type": "file", "label": x["path"]} for x in files]
edges = []
for x in symbols:
    sid = "symbol:" + x["file"] + "::" + x["name"]
    nodes.append({"id": sid, "type": "symbol", "label": x["name"], "kind": x["kind"], "file": x["file"]})
    edges.append({"source": "file:" + x["file"], "target": sid, "type": "declares"})
for x in imports:
    iid = "import:" + x["file"] + "::" + x["module"]
    nodes.append({"id": iid, "type": "import", "label": x["module"], "file": x["file"]})
    edges.append({"source": "file:" + x["file"], "target": iid, "type": "imports"})
nodes.sort(key=lambda x: x["id"])
edges.sort(key=lambda x: (x["source"], x["target"], x["type"]))

data = {"repository": ROOT.name, "file_count": len(files), "symbol_count": len(symbols),
        "import_count": len(imports), "languages": dict(languages.most_common()),
        "files": files, "symbols": symbols, "imports": imports}
graph = {"schema_version": 1, "repository": ROOT.name,
         "description": "Heuristic file/symbol/import graph; relationships are inferred from source text, not runtime traces.",
         "node_count": len(nodes), "edge_count": len(edges), "nodes": nodes, "edges": edges}

OUT.mkdir(parents=True, exist_ok=True)
(OUT / "codebase-map.json").write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\\n", encoding="utf-8")
(OUT / "architecture-graph.json").write_text(json.dumps(graph, indent=2, ensure_ascii=False) + "\\n", encoding="utf-8")

lines = ["# Static codebase analysis", "", f"- Repository: **{ROOT.name}**",
         f"- Source/config/documentation files indexed: **{len(files)}**",
         f"- Heuristically extracted declarations: **{len(symbols)}**",
         f"- Heuristically extracted imports/includes: **{len(imports)}**",
         f"- Knowledge graph: **{len(nodes)} nodes / {len(edges)} edges**", "",
         "> Deterministic, no-API-key analysis. This is a lightweight structural graph, not the AI-generated Understand Anything multi-agent analysis.", "",
         "## File types", "", "| Extension | Files |", "|---|---:|"]
lines += [f"| `{k}` | {v} |" for k, v in languages.most_common()]
lines += ["", "## Largest source files", "", "| File | Lines | Bytes |", "|---|---:|---:|"]
lines += [f"| `{x['path']}` | {x['lines']} | {x['bytes']} |" for x in sorted(files, key=lambda x: x["lines"], reverse=True)[:30]]
lines += ["", "## Declarations (first 300)", ""]
lines += [f"- `{x['file']}` — **{x['kind']}** `{x['name']}`" for x in symbols[:300]]
lines += ["", "## Imports/includes (first 300)", ""]
lines += [f"- `{x['file']}` → `{x['module']}`" for x in imports[:300]]
(OUT / "report.md").write_text("\\n".join(lines) + "\\n", encoding="utf-8")
print(f"Static analysis complete: {len(files)} files, {len(symbols)} declarations, {len(imports)} imports, {len(nodes)} graph nodes")
