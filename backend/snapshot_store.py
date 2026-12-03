"""Lightweight in-memory snapshot store used only when ArangoDB is unreachable (e.g., cloud preview without ARANGO_URL)."""

from __future__ import annotations

import gzip
import json
import logging
import math
from collections import defaultdict, deque
from functools import lru_cache
from pathlib import Path
from typing import Any, Optional

from backend.db import make_maintainer_key, make_pkg_key, sanitize_key
from backend.ingest import (
    enrich_with_osv,
    fetch_npm_package,
    fetch_pypi_package,
    normalize_pkg_name,
)

logger = logging.getLogger("depguard.snapshot")

SNAPSHOT_PATH = Path(__file__).resolve().parent / "data" / "seed_snapshot.json.gz"


def _damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment (Damerau-Levenshtein) distance matching ArangoDB LEVENSHTEIN_DISTANCE."""
    la, lb = len(a), len(b)
    if a == b:
        return 0
    if la == 0:
        return lb
    if lb == 0:
        return la
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,
                d[i][j - 1] + 1,
                d[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[la][lb]


def _cosine(v1: list[float], v2: list[float]) -> float:
    """Compute exact cosine similarity between two numeric vectors."""
    if not v1 or not v2 or len(v1) != len(v2):
        return 0.0
    dot = sum(x * y for x, y in zip(v1, v2))
    n1 = math.sqrt(sum(x * x for x in v1))
    n2 = math.sqrt(sum(y * y for y in v2))
    if n1 == 0.0 or n2 == 0.0:
        return 0.0
    return dot / (n1 * n2)


def _compute_risk_level(pkg: dict[str, Any], has_typosquat_flag: bool = False) -> str:
    if pkg.get("is_synthetic_typosquat") or has_typosquat_flag:
        return "typosquat"
    if (pkg.get("vuln_count") or 0) > 0:
        return "vulnerable"
    if pkg.get("has_install_scripts"):
        return "install_script"
    return "clean"


def _strip_embedding(doc: dict[str, Any]) -> dict[str, Any]:
    out = dict(doc)
    out.pop("readme_embedding", None)
    return out


class SnapshotStore:
    """In-memory graph + vector snapshot mirroring ArangoDB queries."""

    def __init__(self, payload: dict[str, Any]) -> None:
        self.packages: dict[str, dict[str, Any]] = {
            p["_key"]: p for p in payload.get("packages", [])
        }
        self.maintainers: dict[str, dict[str, Any]] = {
            m["_key"]: m for m in payload.get("maintainers", [])
        }
        self.depends_on: list[dict[str, Any]] = list(payload.get("depends_on", []))
        self.maintained_by: list[dict[str, Any]] = list(
            payload.get("maintained_by", [])
        )
        self._rebuild_indices()

    def _rebuild_indices(self) -> None:
        self.out_deps: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.in_deps: dict[str, list[dict[str, Any]]] = defaultdict(list)
        self.pkg_maintainers: dict[str, list[dict[str, Any]]] = defaultdict(list)

        for e in self.depends_on:
            self.out_deps[e["_from"]].append(e)
            self.in_deps[e["_to"]].append(e)

        for e in self.maintained_by:
            m_key = e["_to"].split("/", 1)[-1]
            m_doc = self.maintainers.get(m_key)
            if m_doc:
                self.pkg_maintainers[e["_from"]].append(
                    {
                        "key": m_doc["_key"],
                        "name": m_doc.get("name", ""),
                        "email": m_doc.get("email", ""),
                    }
                )

    def has_package(self, p_key: str) -> bool:
        return p_key in self.packages

    def health_stats(self) -> dict[str, Any]:
        return {
            "status": "ok",
            "backend_mode": "snapshot_fallback",
            "arangodb_version": "snapshot-3.12-fallback",
            "database": "oss_shield_snapshot",
            "counts": {
                "packages": len(self.packages),
                "maintainers": len(self.maintainers),
                "depends_on": len(self.depends_on),
                "maintained_by": len(self.maintained_by),
            },
            "indexes": {
                "pkg_search_view": True,
                "idx_readme_vec": True,
            },
        }

    def search_packages(
        self, query: str, ecosystem: Optional[str] = None, limit: int = 20
    ) -> list[dict[str, Any]]:
        q = (query or "").strip().lower()
        eco = (
            ecosystem.strip().lower()
            if ecosystem and ecosystem.strip().lower() in {"pypi", "npm"}
            else None
        )
        pool = [
            p
            for p in self.packages.values()
            if eco is None or p.get("ecosystem") == eco
        ]
        if not q:
            pool.sort(key=lambda p: p.get("downloads_30d", 0), reverse=True)
            chosen = pool[:limit]
        else:
            scored: list[tuple[int, int, dict[str, Any]]] = []
            for p in pool:
                name_l = p["name"].lower()
                if name_l == q:
                    boost = 3
                elif name_l.startswith(q):
                    boost = 2
                elif q in name_l:
                    boost = 1
                elif _damerau_levenshtein(name_l, q) <= 2:
                    boost = 0
                else:
                    continue
                scored.append((boost, int(p.get("downloads_30d", 0)), p))
            scored.sort(key=lambda x: (x[0], x[1]), reverse=True)
            chosen = [x[2] for x in scored[:limit]]

        out = []
        for doc in chosen:
            clean = _strip_embedding(doc)
            clean["risk_level"] = _compute_risk_level(clean)
            out.append(clean)
        return out

    def get_package_graph(
        self, ecosystem: str, name: str, depth: int = 2
    ) -> Optional[dict[str, Any]]:
        eco = ecosystem.strip().lower()
        norm = normalize_pkg_name(eco, name)
        p_key = make_pkg_key(eco, norm)
        root_doc = self.packages.get(p_key)
        if not root_doc:
            return None

        depth = max(1, min(int(depth), 4))
        start_id = root_doc["_id"]

        vertices: dict[str, dict[str, Any]] = {start_id: _strip_embedding(root_doc)}
        edges_map: dict[str, dict[str, Any]] = {}
        adj: dict[str, list[str]] = defaultdict(list)
        hop_map: dict[str, int] = {start_id: 0}

        queue: deque[tuple[str, int]] = deque([(start_id, 0)])
        while queue:
            curr_id, curr_d = queue.popleft()
            if curr_d >= depth:
                continue
            for e in self.out_deps.get(curr_id, []):
                to_id = e["_to"]
                to_key = to_id.split("/", 1)[-1]
                to_doc = self.packages.get(to_key)
                if not to_doc:
                    continue
                vertices[to_id] = _strip_embedding(to_doc)
                if e["_id"] not in edges_map:
                    edges_map[e["_id"]] = e
                    adj[curr_id].append(to_id)
                if to_id not in hop_map:
                    hop_map[to_id] = curr_d + 1
                    queue.append((to_id, curr_d + 1))

        layers: dict[int, list[str]] = defaultdict(list)
        for vid in vertices:
            layers[hop_map.get(vid, depth)].append(vid)
        for h in layers:
            layers[h].sort(key=lambda vid: (vid != start_id, vertices[vid].get("name", "")))

        x_spacing = 290
        y_spacing = 175
        nodes: list[dict[str, Any]] = []
        for h, vids in sorted(layers.items()):
            total_width = (len(vids) - 1) * x_spacing
            start_x = -total_width / 2.0
            for idx, vid in enumerate(vids):
                v = vertices[vid]
                nodes.append(
                    {
                        "id": vid,
                        "type": "packageNode",
                        "position": {
                            "x": round(start_x + idx * x_spacing, 1),
                            "y": round(h * y_spacing, 1),
                        },
                        "data": {
                            "id": vid,
                            "key": v["_key"],
                            "ecosystem": v["ecosystem"],
                            "name": v["name"],
                            "version": v.get("version", ""),
                            "summary": v.get("summary", ""),
                            "downloads_30d": v.get("downloads_30d", 0),
                            "vuln_count": v.get("vuln_count", 0),
                            "osv_vulns": v.get("osv_vulns", []),
                            "has_install_scripts": bool(v.get("has_install_scripts")),
                            "install_script_details": v.get("install_script_details", ""),
                            "is_synthetic_typosquat": bool(v.get("is_synthetic_typosquat")),
                            "release_timestamp": v.get("release_timestamp", ""),
                            "homepage": v.get("homepage", ""),
                            "license": v.get("license", ""),
                            "dependency_count": v.get("dependency_count", 0),
                            "maintainers": self.pkg_maintainers.get(vid, []),
                            "hop": h,
                            "is_root": vid == start_id,
                            "risk_level": _compute_risk_level(v),
                        },
                    }
                )

        rf_edges = []
        for e in edges_map.values():
            target_v = vertices.get(e["_to"], {})
            target_risk = _compute_risk_level(target_v)
            rf_edges.append(
                {
                    "id": e["_id"],
                    "source": e["_from"],
                    "target": e["_to"],
                    "label": e.get("version_constraint") or "*",
                    "animated": target_risk in {"vulnerable", "typosquat"},
                    "data": {
                        "version_constraint": e.get("version_constraint") or "*",
                        "target_risk": target_risk,
                    },
                }
            )

        root_clean = _strip_embedding(root_doc)
        root_clean["risk_level"] = _compute_risk_level(root_clean)
        root_clean["maintainers"] = self.pkg_maintainers.get(start_id, [])

        return {
            "root": root_clean,
            "depth": depth,
            "nodes": nodes,
            "edges": rf_edges,
            "maintainers": self.pkg_maintainers.get(start_id, []),
        }

    def get_blast_radius(
        self, ecosystem: str, name: str, max_depth: int = 5
    ) -> Optional[dict[str, Any]]:
        eco = ecosystem.strip().lower()
        norm = normalize_pkg_name(eco, name)
        p_key = make_pkg_key(eco, norm)
        target_doc = self.packages.get(p_key)
        if not target_doc:
            return None

        max_depth = max(1, min(int(max_depth), 8))
        start_id = target_doc["_id"]

        hop_map: dict[str, int] = {}
        queue: deque[tuple[str, int]] = deque([(start_id, 0)])
        visited_depth: dict[str, int] = {start_id: 0}
        while queue:
            curr_id, curr_d = queue.popleft()
            if curr_d >= max_depth:
                continue
            for e in self.in_deps.get(curr_id, []):
                frm_id = e["_from"]
                nxt_d = curr_d + 1
                if frm_id not in visited_depth or nxt_d < visited_depth[frm_id]:
                    visited_depth[frm_id] = nxt_d
                    if frm_id != start_id:
                        hop_map[frm_id] = nxt_d
                    queue.append((frm_id, nxt_d))

        dependents: list[dict[str, Any]] = []
        by_hop: dict[str, list[dict[str, Any]]] = defaultdict(list)
        total_downloads = 0

        for vid, h in hop_map.items():
            vkey = vid.split("/", 1)[-1]
            vdoc = self.packages.get(vkey)
            if not vdoc:
                continue
            dep = {
                "id": vid,
                "key": vdoc["_key"],
                "ecosystem": vdoc["ecosystem"],
                "name": vdoc["name"],
                "version": vdoc.get("version", ""),
                "downloads_30d": vdoc.get("downloads_30d", 0),
                "vuln_count": vdoc.get("vuln_count", 0),
                "has_install_scripts": vdoc.get("has_install_scripts", False),
                "is_synthetic_typosquat": vdoc.get("is_synthetic_typosquat", False),
                "hop": h,
                "risk_level": _compute_risk_level(vdoc),
            }
            dependents.append(dep)
            total_downloads += int(dep.get("downloads_30d") or 0)

        dependents.sort(key=lambda d: (d["hop"], -int(d.get("downloads_30d") or 0)))
        for dep in dependents:
            by_hop[str(dep["hop"])].append(dep)

        return {
            "target": _strip_embedding(target_doc),
            "max_depth": max_depth,
            "total_exposed_packages": len(dependents),
            "total_exposed_downloads_30d": total_downloads,
            "by_hop": dict(sorted(by_hop.items(), key=lambda kv: int(kv[0]))),
            "dependents": dependents,
        }

    def get_typosquats(self, ecosystem: str, name: str) -> Optional[dict[str, Any]]:
        eco = ecosystem.strip().lower()
        norm = normalize_pkg_name(eco, name)
        p_key = make_pkg_key(eco, norm)
        target_doc = self.packages.get(p_key)
        if not target_doc:
            return None

        target_id = target_doc["_id"]
        target_emb = target_doc.get("readme_embedding") or []
        target_dl = max(int(target_doc.get("downloads_30d") or 1), 1)

        candidates_by_id: dict[str, dict[str, Any]] = {}
        for cand in self.packages.values():
            if cand["_id"] == target_id or cand["ecosystem"] != eco:
                continue
            ed = _damerau_levenshtein(cand["name"], norm)
            cos_sim = _cosine(cand.get("readme_embedding") or [], target_emb)
            if ed <= 2 or cos_sim >= 0.72:
                name_sim = max(0.0, 1.0 - (ed / max(len(norm), 3.0)))
                combined_score = round(cos_sim * 0.65 + name_sim * 0.35, 4)
                candidates_by_id[cand["_id"]] = {
                    "id": cand["_id"],
                    "key": cand["_key"],
                    "ecosystem": cand["ecosystem"],
                    "name": cand["name"],
                    "version": cand.get("version", ""),
                    "summary": cand.get("summary", ""),
                    "downloads_30d": cand.get("downloads_30d", 0),
                    "vuln_count": cand.get("vuln_count", 0),
                    "has_install_scripts": bool(cand.get("has_install_scripts")),
                    "is_synthetic_typosquat": bool(cand.get("is_synthetic_typosquat")),
                    "edit_distance": ed,
                    "cosine_similarity": round(cos_sim, 4),
                    "combined_score": combined_score,
                    "match_source": "snapshot_levenshtein" if ed <= 2 else "snapshot_vector",
                }

        matches: list[dict[str, Any]] = []
        for cand in candidates_by_id.values():
            cand_dl = max(int(cand.get("downloads_30d") or 1), 1)
            ratio = cand_dl / target_dl
            cos_sim = float(cand["cosine_similarity"])
            ed = int(cand["edit_distance"])

            if target_doc.get("is_synthetic_typosquat") or (ratio >= 20 and cos_sim >= 0.6):
                relationship = "impersonated_target"
            elif cand.get("is_synthetic_typosquat") or (
                ed <= 2 and cos_sim >= 0.6 and ratio <= 0.05
            ) or (ed <= 2 and (cand.get("has_install_scripts") or cand.get("vuln_count", 0) > 0)):
                relationship = "suspected_typosquat"
            elif cos_sim >= 0.78:
                relationship = "readme_clone"
            else:
                relationship = "lexical_neighbor"

            cand["relationship"] = relationship
            cand["risk_level"] = _compute_risk_level(
                cand, has_typosquat_flag=(relationship == "suspected_typosquat")
            )
            matches.append(cand)

        matches.sort(key=lambda m: (m["combined_score"], m["cosine_similarity"]), reverse=True)
        matches = matches[:25]

        target_clean = _strip_embedding(target_doc)
        target_is_suspect = bool(target_clean.get("is_synthetic_typosquat")) or any(
            m["relationship"] == "impersonated_target" for m in matches
        )
        target_clean["risk_level"] = _compute_risk_level(
            target_clean, has_typosquat_flag=target_is_suspect
        )

        return {
            "target": target_clean,
            "matches": matches,
            "total_matches": len(matches),
            "typosquat_detected": target_is_suspect
            or any(m["relationship"] == "suspected_typosquat" for m in matches),
        }

    async def ingest_missing_live(self, missing_seeds: list[tuple[str, str]]) -> int:
        """Fetch unseen lockfile packages live from PyPI/npm + OSV.dev into memory without PyTorch overhead."""
        import asyncio
        import httpx

        if not missing_seeds:
            return 0
        sem = asyncio.Semaphore(10)
        fetched: list[dict[str, Any]] = []
        async with httpx.AsyncClient(follow_redirects=True) as client:
            async def _one(eco: str, name: str):
                if eco == "pypi":
                    return await fetch_pypi_package(client, sem, name)
                return await fetch_npm_package(client, sem, name)

            results = await asyncio.gather(*(_one(e, n) for e, n in missing_seeds))
            fetched = [r for r in results if r is not None]
            if fetched:
                await enrich_with_osv(client, fetched)

        added = 0
        for pkg in fetched:
            eco = pkg["ecosystem"]
            name = pkg["name"]
            p_key = make_pkg_key(eco, name)
            vulns = pkg.get("osv_vulns") or []
            self.packages[p_key] = {
                "_id": f"packages/{p_key}",
                "_key": p_key,
                "ecosystem": eco,
                "name": name,
                "version": pkg["version"],
                "summary": pkg["summary"],
                "description_snippet": pkg["description_snippet"],
                "release_timestamp": pkg["release_timestamp"],
                "homepage": pkg["homepage"],
                "license": pkg["license"],
                "has_install_scripts": bool(pkg["has_install_scripts"]),
                "install_script_details": pkg["install_script_details"],
                "downloads_30d": int(pkg["downloads_30d"]),
                "osv_vulns": vulns,
                "vuln_count": len(vulns),
                "dependency_count": len(pkg["dependencies"]),
                "is_synthetic_typosquat": False,
                "readme_embedding": [],
            }
            for dep_name, constraint in pkg["dependencies"]:
                dep_key = make_pkg_key(eco, dep_name)
                if dep_key in self.packages and dep_key != p_key:
                    self.depends_on.append(
                        {
                            "_id": f"depends_on/{sanitize_key(f'{p_key}__dep__{dep_key}')}",
                            "_key": sanitize_key(f"{p_key}__dep__{dep_key}"),
                            "_from": f"packages/{p_key}",
                            "_to": f"packages/{dep_key}",
                            "ecosystem": eco,
                            "version_constraint": constraint or "*",
                        }
                    )
            for m in pkg["maintainers"]:
                m_key = make_maintainer_key(eco, m["name"])
                self.maintainers[m_key] = {
                    "_id": f"maintainers/{m_key}",
                    "_key": m_key,
                    "ecosystem": eco,
                    "name": m["name"],
                    "email": m.get("email", ""),
                }
                self.maintained_by.append(
                    {
                        "_id": f"maintained_by/{sanitize_key(f'{p_key}__mnt__{m_key}')}",
                        "_key": sanitize_key(f"{p_key}__mnt__{m_key}"),
                        "_from": f"packages/{p_key}",
                        "_to": f"maintainers/{m_key}",
                        "ecosystem": eco,
                    }
                )
            added += 1

        if added:
            self._rebuild_indices()
        return added

    def analyze_lockfile_packages(
        self, ecosystem: str, direct_deps: list[dict[str, str]]
    ) -> dict[str, Any]:
        findings: list[dict[str, Any]] = []
        all_transitive_risks: list[dict[str, Any]] = []
        seen_trans: set[str] = set()

        for dep in direct_deps:
            name = dep["name"]
            spec = dep.get("spec", "*")
            p_key = make_pkg_key(ecosystem, name)
            pkg = self.packages.get(p_key)
            if not pkg:
                findings.append(
                    {
                        "name": name,
                        "ecosystem": ecosystem,
                        "requested_spec": spec,
                        "status": "not_found",
                        "risk_level": "unknown",
                        "vuln_count": 0,
                        "has_install_scripts": False,
                        "typosquat_alerts": [],
                        "transitive_issues": [],
                    }
                )
                continue

            typo_report = self.get_typosquats(ecosystem, name) or {"matches": []}
            impersonated = [
                m for m in typo_report["matches"] if m["relationship"] == "impersonated_target"
            ]
            suspects = [
                m for m in typo_report["matches"] if m["relationship"] == "suspected_typosquat"
            ]

            trans_rows = []
            visited: set[str] = {pkg["_id"]}
            q: deque[tuple[str, int]] = deque([(pkg["_id"], 0)])
            while q:
                cid, d = q.popleft()
                if d >= 3:
                    continue
                for e in self.out_deps.get(cid, []):
                    tid = e["_to"]
                    if tid in visited:
                        continue
                    visited.add(tid)
                    tkey = tid.split("/", 1)[-1]
                    tdoc = self.packages.get(tkey)
                    if not tdoc:
                        continue
                    tr = {
                        "key": tdoc["_key"],
                        "name": tdoc["name"],
                        "version": tdoc.get("version", ""),
                        "ecosystem": tdoc["ecosystem"],
                        "vuln_count": tdoc.get("vuln_count", 0),
                        "osv_vulns": tdoc.get("osv_vulns", []),
                        "has_install_scripts": bool(tdoc.get("has_install_scripts")),
                        "is_synthetic_typosquat": bool(tdoc.get("is_synthetic_typosquat")),
                        "hop": d + 1,
                    }
                    tr["risk_level"] = _compute_risk_level(tr)
                    trans_rows.append(tr)
                    q.append((tid, d + 1))

            trans_issues = []
            for tr in trans_rows:
                if tr["risk_level"] != "clean":
                    trans_issues.append(tr)
                    if tr["key"] not in seen_trans:
                        seen_trans.add(tr["key"])
                        all_transitive_risks.append(tr)

            is_typo = bool(pkg.get("is_synthetic_typosquat")) or len(impersonated) > 0
            findings.append(
                {
                    "key": pkg["_key"],
                    "name": pkg["name"],
                    "version": pkg.get("version", ""),
                    "ecosystem": ecosystem,
                    "requested_spec": spec,
                    "status": "audited",
                    "risk_level": _compute_risk_level(pkg, has_typosquat_flag=is_typo),
                    "vuln_count": pkg.get("vuln_count", 0),
                    "osv_vulns": pkg.get("osv_vulns", []),
                    "has_install_scripts": bool(pkg.get("has_install_scripts")),
                    "install_script_details": pkg.get("install_script_details", ""),
                    "typosquat_alerts": impersonated + suspects,
                    "transitive_count": len(trans_rows),
                    "transitive_issues": trans_issues,
                }
            )

        critical_vulns = sum(f.get("vuln_count", 0) for f in findings) + sum(
            t.get("vuln_count", 0) for t in all_transitive_risks
        )
        install_script_pkgs = sum(1 for f in findings if f.get("has_install_scripts")) + sum(
            1 for t in all_transitive_risks if t.get("has_install_scripts")
        )
        typosquat_suspects = sum(1 for f in findings if f.get("risk_level") == "typosquat")

        return {
            "ecosystem": ecosystem,
            "direct_count": len(direct_deps),
            "summary": {
                "critical_vulns": critical_vulns,
                "install_script_pkgs": install_script_pkgs,
                "typosquat_suspects": typosquat_suspects,
                "transitive_risk_nodes": len(all_transitive_risks),
            },
            "findings": findings,
            "transitive_risks": all_transitive_risks,
        }


@lru_cache(maxsize=1)
def get_snapshot_store() -> Optional[SnapshotStore]:
    """Load the gzipped dataset snapshot from disk if present."""
    if not SNAPSHOT_PATH.exists():
        logger.warning("Snapshot file not found at %s", SNAPSHOT_PATH)
        return None
    with gzip.open(SNAPSHOT_PATH, "rt", encoding="utf-8") as fh:
        payload = json.load(fh)
    logger.info(
        "Loaded snapshot fallback (%d packages) from %s",
        len(payload.get("packages", [])),
        SNAPSHOT_PATH.name,
    )
    return SnapshotStore(payload)
