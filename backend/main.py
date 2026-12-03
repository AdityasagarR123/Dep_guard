"""FastAPI REST service for DepGuard supply-chain forensics."""

from __future__ import annotations

import json
import logging
import re
from typing import Any, Optional

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from packaging.requirements import InvalidRequirement, Requirement

from backend.db import get_db, make_pkg_key
from backend.ingest import crawl_and_ingest, normalize_pkg_name
from backend.queries import (
    analyze_lockfile_packages,
    get_blast_radius,
    get_health_stats,
    get_package_graph,
    get_typosquats,
    is_arango_live,
    search_packages,
)
from backend.snapshot_store import get_snapshot_store

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("depguard.api")

app = FastAPI(
    title="DepGuard Supply-Chain Security API",
    description="Multi-Model Dependency Forensics backed by ArangoDB 3.12",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _parse_requirements_txt(raw_text: str) -> list[dict[str, str]]:
    """Parse package names and version specifiers from requirements.txt text."""
    deps: list[dict[str, str]] = []
    seen: set[str] = set()
    for line in raw_text.splitlines():
        cleaned = line.split("#", 1)[0].strip()
        if not cleaned or cleaned.startswith(("-", "--")):
            continue
        try:
            req = Requirement(cleaned)
            norm = normalize_pkg_name("pypi", req.name)
            spec = str(req.specifier) if req.specifier else "*"
        except InvalidRequirement:
            m = re.match(r"^([A-Za-z0-9._-]+)(.*)$", cleaned)
            if not m:
                continue
            norm = normalize_pkg_name("pypi", m.group(1))
            spec = m.group(2).strip() or "*"
        if norm not in seen:
            seen.add(norm)
            deps.append({"name": norm, "spec": spec})
    return deps


def _parse_package_json(raw_text: str) -> list[dict[str, str]]:
    """Parse dependencies from package.json content."""
    data = json.loads(raw_text)
    deps: list[dict[str, str]] = []
    seen: set[str] = set()
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        block = data.get(section)
        if not isinstance(block, dict):
            continue
        for pkg_name, spec in block.items():
            norm = normalize_pkg_name("npm", str(pkg_name))
            if norm and norm not in seen:
                seen.add(norm)
                deps.append({"name": norm, "spec": str(spec or "*")})
    return deps


@app.get("/")
def api_root() -> dict[str, Any]:
    """Service root endpoint so direct visits return status and API links."""
    return {
        "service": "DepGuard Supply-Chain Security API",
        "status": "ok",
        "docs": "/docs",
        "health": "/api/health",
    }


@app.get("/api/health")
def api_health() -> dict[str, Any]:
    """Verify ArangoDB connectivity and return graph collection counts."""
    try:
        return get_health_stats()
    except Exception as exc:
        raise HTTPException(status_code=503, detail=f"ArangoDB unavailable: {exc}") from exc


@app.get("/api/packages/search")
def api_search_packages(
    q: str = Query(default="", description="Package name prefix or fuzzy query"),
    ecosystem: Optional[str] = Query(default=None, description="Optional filter: pypi or npm"),
    limit: int = Query(default=20, ge=1, le=100),
) -> dict[str, Any]:
    """Search indexed packages by prefix/fuzzy match and return risk badges."""
    items = search_packages(query=q, ecosystem=ecosystem, limit=limit)
    return {"query": q, "ecosystem": ecosystem, "count": len(items), "results": items}


@app.get("/api/package/{ecosystem}/{name:path}/graph")
def api_package_graph(
    ecosystem: str,
    name: str,
    depth: int = Query(default=2, ge=1, le=4),
) -> dict[str, Any]:
    """Return layered React Flow dependency graph and maintainers for a package."""
    graph = get_package_graph(ecosystem=ecosystem, name=name, depth=depth)
    if graph is None:
        raise HTTPException(status_code=404, detail=f"Package {ecosystem}:{name} not found")
    return graph


@app.get("/api/package/{ecosystem}/{name:path}/blast-radius")
def api_package_blast_radius(
    ecosystem: str,
    name: str,
    max_depth: int = Query(default=5, ge=1, le=8),
) -> dict[str, Any]:
    """Return downstream dependents grouped by hop distance."""
    report = get_blast_radius(ecosystem=ecosystem, name=name, max_depth=max_depth)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Package {ecosystem}:{name} not found")
    return report


@app.get("/api/package/{ecosystem}/{name:path}/typosquats")
def api_package_typosquats(ecosystem: str, name: str) -> dict[str, Any]:
    """Detect potential typosquats or cloned packages via ArangoSearch + Cosine Similarity."""
    report = get_typosquats(ecosystem=ecosystem, name=name)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Package {ecosystem}:{name} not found")
    return report


@app.post("/api/scan/lockfile")
async def api_scan_lockfile(file: UploadFile = File(...)) -> dict[str, Any]:
    """Parse an uploaded requirements.txt or package.json, ingest missing packages on the fly, and audit risks."""
    filename = (file.filename or "requirements.txt").lower()
    raw_bytes = await file.read()
    try:
        raw_text = raw_bytes.decode("utf-8", errors="replace")
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Unable to read uploaded file: {exc}") from exc

    if filename.endswith(".json") or raw_text.lstrip().startswith("{"):
        ecosystem = "npm"
        try:
            direct_deps = _parse_package_json(raw_text)
        except json.JSONDecodeError as exc:
            raise HTTPException(status_code=400, detail=f"Invalid package.json: {exc}") from exc
    else:
        ecosystem = "pypi"
        direct_deps = _parse_requirements_txt(raw_text)

    if not direct_deps:
        raise HTTPException(status_code=400, detail="No dependencies found in uploaded file")

    newly_ingested_count = 0
    if is_arango_live():
        db = get_db()
        packages_col = db.collection("packages")
        missing_seeds: list[tuple[str, str]] = []
        for dep in direct_deps:
            p_key = make_pkg_key(ecosystem, dep["name"])
            if not packages_col.has(p_key):
                missing_seeds.append((ecosystem, dep["name"]))

        if missing_seeds:
            logger.info("On-the-fly ingesting %d missing packages from %s", len(missing_seeds), filename)
            ingest_stats = await crawl_and_ingest(
                seeds=missing_seeds,
                depth=1,
                include_synthetic=False,
                max_packages=60,
            )
            newly_ingested_count = ingest_stats.get("packages", 0)

        audit = analyze_lockfile_packages(ecosystem=ecosystem, direct_deps=direct_deps, db=db)
    else:
        store = get_snapshot_store()
        if store is None:
            raise HTTPException(status_code=503, detail="Database and snapshot fallback unavailable")
        missing_seeds = [
            (ecosystem, dep["name"])
            for dep in direct_deps
            if not store.has_package(make_pkg_key(ecosystem, dep["name"]))
        ]
        if missing_seeds:
            newly_ingested_count = await store.ingest_missing_live(missing_seeds)
        audit = store.analyze_lockfile_packages(ecosystem=ecosystem, direct_deps=direct_deps)

    audit["filename"] = file.filename or filename
    audit["newly_ingested_count"] = newly_ingested_count
    return audit
