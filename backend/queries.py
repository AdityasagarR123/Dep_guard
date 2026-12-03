"""AQL multi-model queries for DepGuard: search, graph traversal, blast radius, and hybrid typosquat detection."""

from __future__ import annotations

import logging
import os
import time
from collections import defaultdict, deque
from typing import Any, Optional

from arango.database import StandardDatabase

from backend.db import get_db, make_pkg_key
from backend.init_db import VECTOR_INDEX_NAME, VIEW_NAME
from backend.ingest import normalize_pkg_name
from backend.snapshot_store import get_snapshot_store

logger = logging.getLogger("depguard.queries")

_ARANGO_UNAVAILABLE_UNTIL = 0.0


def is_arango_live(db: Optional[StandardDatabase] = None) -> bool:
    """Return True if ArangoDB is reachable; caches unreachable state briefly to avoid retry latency."""
    global _ARANGO_UNAVAILABLE_UNTIL
    if os.getenv("RENDER") and not os.getenv("ARANGO_URL"):
        return False
    now = time.monotonic()
    if now < _ARANGO_UNAVAILABLE_UNTIL:
        return False
    try:
        target_db = db or get_db()
        target_db.version()
        return True
    except Exception as exc:
        logger.warning("ArangoDB unreachable (%s); using snapshot fallback if available", exc)
        _ARANGO_UNAVAILABLE_UNTIL = now + 30.0
        return False


def compute_risk_level(pkg: dict[str, Any], has_typosquat_flag: bool = False) -> str:
    """Classify package risk status for node color-coding and badges."""
    if pkg.get("is_synthetic_typosquat") or has_typosquat_flag:
        return "typosquat"
    if (pkg.get("vuln_count") or 0) > 0:
        return "vulnerable"
    if pkg.get("has_install_scripts"):
        return "install_script"
    return "clean"


def _strip_embedding(doc: dict[str, Any]) -> dict[str, Any]:
    """Remove bulky 384-dim vectors from API JSON payloads."""
    out = dict(doc)
    out.pop("readme_embedding", None)
    return out


def get_health_stats(db: Optional[StandardDatabase] = None) -> dict[str, Any]:
    """Verify ArangoDB connectivity and return collection & index counts."""
    if not is_arango_live(db):
        store = get_snapshot_store()
        if store is not None:
            return store.health_stats()
        raise RuntimeError("ArangoDB unavailable and no snapshot fallback found")

    if db is None:
        db = get_db()

    version = db.version()
    pkg_count = db.collection("packages").count() if db.has_collection("packages") else 0
    mnt_count = db.collection("maintainers").count() if db.has_collection("maintainers") else 0
    dep_count = db.collection("depends_on").count() if db.has_collection("depends_on") else 0
    mnt_edge_count = db.collection("maintained_by").count() if db.has_collection("maintained_by") else 0

    views = {v["name"] for v in db.views()}
    pkg_indexes = {idx.get("name") for idx in db.collection("packages").indexes()} if db.has_collection("packages") else set()

    return {
        "status": "ok",
        "backend_mode": "arangodb_live",
        "arangodb_version": version,
        "database": db.name,
        "counts": {
            "packages": pkg_count,
            "maintainers": mnt_count,
            "depends_on": dep_count,
            "maintained_by": mnt_edge_count,
        },
        "indexes": {
            "pkg_search_view": VIEW_NAME in views,
            "idx_readme_vec": VECTOR_INDEX_NAME in pkg_indexes,
        },
    }


def search_packages(
    query: str,
    ecosystem: Optional[str] = None,
    limit: int = 20,
    db: Optional[StandardDatabase] = None,
) -> list[dict[str, Any]]:
    """Search packages by prefix, substring, or Levenshtein fuzzy match via pkg_search_view + packages."""
    if not is_arango_live(db):
        store = get_snapshot_store()
        if store is not None:
            return store.search_packages(query=query, ecosystem=ecosystem, limit=limit)
        raise RuntimeError("ArangoDB unavailable")

    if db is None:
        db = get_db()

    q = (query or "").strip().lower()
    eco = ecosystem.strip().lower() if ecosystem and ecosystem.strip().lower() in {"pypi", "npm"} else None

    if not q:
        aql = """
        FOR p IN packages
          FILTER @eco == null OR p.ecosystem == @eco
          SORT p.downloads_30d DESC
          LIMIT @limit
          RETURN UNSET(p, "readme_embedding")
        """
        rows = list(db.aql.execute(aql, bind_vars={"eco": eco, "limit": limit}))
    else:
        aql = f"""
        LET fuzzy_hits = (
          FOR p IN {VIEW_NAME}
            SEARCH (@eco == null OR ANALYZER(p.ecosystem == @eco, "identity"))
              AND (
                ANALYZER(STARTS_WITH(p.name, @q), "identity")
                OR ANALYZER(LEVENSHTEIN_MATCH(p.name, @q, 2, false), "identity")
              )
            RETURN UNSET(p, "readme_embedding")
        )
        LET substr_hits = (
          FOR p IN packages
            FILTER (@eco == null OR p.ecosystem == @eco)
              AND CONTAINS(LOWER(p.name), @q)
            LIMIT 30
            RETURN UNSET(p, "readme_embedding")
        )
        FOR doc IN UNION_DISTINCT(fuzzy_hits, substr_hits)
          LET exact_boost = LOWER(doc.name) == @q ? 3 : (STARTS_WITH(LOWER(doc.name), @q) ? 2 : (CONTAINS(LOWER(doc.name), @q) ? 1 : 0))
          SORT exact_boost DESC, doc.downloads_30d DESC
          LIMIT @limit
          RETURN doc
        """
        rows = list(db.aql.execute(aql, bind_vars={"q": q, "eco": eco, "limit": limit}))

    for row in rows:
        row["risk_level"] = compute_risk_level(row)
    return rows


def get_package_graph(
    ecosystem: str,
    name: str,
    depth: int = 2,
    db: Optional[StandardDatabase] = None,
) -> Optional[dict[str, Any]]:
    """Traverse OUTBOUND depends_on (1..depth) and maintained_by (1..1) and return layered React Flow graph."""
    if not is_arango_live(db):
        store = get_snapshot_store()
        if store is not None:
            return store.get_package_graph(ecosystem=ecosystem, name=name, depth=depth)
        raise RuntimeError("ArangoDB unavailable")

    if db is None:
        db = get_db()

    eco = ecosystem.strip().lower()
    norm = normalize_pkg_name(eco, name)
    p_key = make_pkg_key(eco, norm)
    start_id = f"packages/{p_key}"

    if not db.collection("packages").has(p_key):
        return None

    depth = max(1, min(int(depth), 4))

    aql = """
    LET root_doc = DOCUMENT(@start_id)
    LET dep_paths = (
      FOR v, e, p IN 1..@depth OUTBOUND @start_id depends_on
        OPTIONS { uniqueVertices: "none", bfs: true }
        RETURN {
          vertex: UNSET(v, "readme_embedding"),
          edge: e,
          depth: LENGTH(p.edges)
        }
    )
    LET all_pkg_ids = UNIQUE(APPEND([@start_id], dep_paths[*].vertex._id))
    LET maintainer_links = (
      FOR pid IN all_pkg_ids
        FOR m IN 1..1 OUTBOUND pid maintained_by
          RETURN { pkg_id: pid, maintainer: m }
    )
    RETURN {
      root: UNSET(root_doc, "readme_embedding"),
      dep_paths: dep_paths,
      maintainer_links: maintainer_links
    }
    """
    result = next(
        db.aql.execute(aql, bind_vars={"start_id": start_id, "depth": depth}),
        None,
    )
    if not result or not result.get("root"):
        return None

    root_doc = result["root"]
    vertices: dict[str, dict[str, Any]] = {root_doc["_id"]: root_doc}
    edges_map: dict[str, dict[str, Any]] = {}
    adj: dict[str, list[str]] = defaultdict(list)

    for item in result.get("dep_paths") or []:
        v = item.get("vertex")
        e = item.get("edge")
        if not v or not e:
            continue
        vertices[v["_id"]] = v
        e_id = e["_id"]
        if e_id not in edges_map:
            edges_map[e_id] = e
            adj[e["_from"]].append(e["_to"])

    maintainers_by_pkg: dict[str, list[dict[str, Any]]] = defaultdict(list)
    seen_mnt: dict[str, set[str]] = defaultdict(set)
    for link in result.get("maintainer_links") or []:
        pid = link["pkg_id"]
        m = link["maintainer"]
        if m and m["_id"] not in seen_mnt[pid]:
            seen_mnt[pid].add(m["_id"])
            maintainers_by_pkg[pid].append(
                {"key": m["_key"], "name": m.get("name", ""), "email": m.get("email", "")}
            )

    # Compute shortest hop distance from root using BFS for deterministic layered layout
    hop_map: dict[str, int] = {start_id: 0}
    queue: deque[str] = deque([start_id])
    while queue:
        curr = queue.popleft()
        for nxt in adj.get(curr, []):
            if nxt not in hop_map:
                hop_map[nxt] = hop_map[curr] + 1
                queue.append(nxt)

    layers: dict[int, list[str]] = defaultdict(list)
    for vid in vertices:
        h = hop_map.get(vid, depth)
        layers[h].append(vid)

    for h in layers:
        layers[h].sort(key=lambda vid: (vid != start_id, vertices[vid].get("name", "")))

    x_spacing = 290
    y_spacing = 175
    nodes: list[dict[str, Any]] = []
    for h, vids in sorted(layers.items()):
        count = len(vids)
        total_width = (count - 1) * x_spacing
        start_x = -total_width / 2.0
        for idx, vid in enumerate(vids):
            v = vertices[vid]
            risk_level = compute_risk_level(v)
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
                        "maintainers": maintainers_by_pkg.get(vid, []),
                        "hop": h,
                        "is_root": vid == start_id,
                        "risk_level": risk_level,
                    },
                }
            )

    rf_edges: list[dict[str, Any]] = []
    for e in edges_map.values():
        target_v = vertices.get(e["_to"], {})
        target_risk = compute_risk_level(target_v)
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
    root_clean["risk_level"] = compute_risk_level(root_clean)
    root_clean["maintainers"] = maintainers_by_pkg.get(start_id, [])

    return {
        "root": root_clean,
        "depth": depth,
        "nodes": nodes,
        "edges": rf_edges,
        "maintainers": maintainers_by_pkg.get(start_id, []),
    }


def get_blast_radius(
    ecosystem: str,
    name: str,
    max_depth: int = 5,
    db: Optional[StandardDatabase] = None,
) -> Optional[dict[str, Any]]:
    """Compute INBOUND transitive dependents up to max_depth hops."""
    if not is_arango_live(db):
        store = get_snapshot_store()
        if store is not None:
            return store.get_blast_radius(ecosystem=ecosystem, name=name, max_depth=max_depth)
        raise RuntimeError("ArangoDB unavailable")

    if db is None:
        db = get_db()

    eco = ecosystem.strip().lower()
    norm = normalize_pkg_name(eco, name)
    p_key = make_pkg_key(eco, norm)
    start_id = f"packages/{p_key}"

    if not db.collection("packages").has(p_key):
        return None

    max_depth = max(1, min(int(max_depth), 8))

    aql = """
    LET target = UNSET(DOCUMENT(@start_id), "readme_embedding")
    LET hits = (
      FOR v, e, p IN 1..@max_depth INBOUND @start_id depends_on
        OPTIONS { uniqueVertices: "path", bfs: true }
        COLLECT vid = v._id, vdoc = UNSET(v, "readme_embedding")
        AGGREGATE min_hop = MIN(LENGTH(p.edges))
        SORT min_hop ASC, vdoc.downloads_30d DESC
        RETURN {
          id: vid,
          key: vdoc._key,
          ecosystem: vdoc.ecosystem,
          name: vdoc.name,
          version: vdoc.version,
          downloads_30d: vdoc.downloads_30d,
          vuln_count: vdoc.vuln_count,
          has_install_scripts: vdoc.has_install_scripts,
          is_synthetic_typosquat: vdoc.is_synthetic_typosquat,
          hop: min_hop
        }
    )
    RETURN { target: target, dependents: hits }
    """
    res = next(
        db.aql.execute(aql, bind_vars={"start_id": start_id, "max_depth": max_depth}),
        None,
    )
    if not res or not res.get("target"):
        return None

    dependents = res.get("dependents") or []
    by_hop: dict[str, list[dict[str, Any]]] = defaultdict(list)
    total_downloads = 0
    for dep in dependents:
        dep["risk_level"] = compute_risk_level(dep)
        by_hop[str(dep["hop"])].append(dep)
        total_downloads += int(dep.get("downloads_30d") or 0)

    return {
        "target": res["target"],
        "max_depth": max_depth,
        "total_exposed_packages": len(dependents),
        "total_exposed_downloads_30d": total_downloads,
        "by_hop": dict(sorted(by_hop.items(), key=lambda kv: int(kv[0]))),
        "dependents": dependents,
    }


def get_typosquats(
    ecosystem: str,
    name: str,
    db: Optional[StandardDatabase] = None,
) -> Optional[dict[str, Any]]:
    """Hybrid ArangoSearch (LEVENSHTEIN_MATCH) + Vector Cosine Similarity typosquat & clone radar."""
    if not is_arango_live(db):
        store = get_snapshot_store()
        if store is not None:
            return store.get_typosquats(ecosystem=ecosystem, name=name)
        raise RuntimeError("ArangoDB unavailable")

    if db is None:
        db = get_db()

    eco = ecosystem.strip().lower()
    norm = normalize_pkg_name(eco, name)
    p_key = make_pkg_key(eco, norm)
    target_doc = db.collection("packages").get(p_key)
    if not target_doc:
        return None

    target_id = target_doc["_id"]
    target_emb = target_doc.get("readme_embedding") or []
    has_vec_idx = any(
        idx.get("name") == VECTOR_INDEX_NAME for idx in db.collection("packages").indexes()
    )

    # Primary hybrid query: pkg_search_view LEVENSHTEIN_MATCH + COSINE_SIMILARITY in single AQL query
    hybrid_aql = f"""
    FOR candidate IN {VIEW_NAME}
      SEARCH ANALYZER(candidate.ecosystem == @ecosystem, "identity")
        AND ANALYZER(LEVENSHTEIN_MATCH(candidate.name, @target_name, 2, false), "identity")
      FILTER candidate._id != @target_id
      LET edit_distance = LEVENSHTEIN_DISTANCE(candidate.name, @target_name)
      LET cosine_sim = (
        IS_ARRAY(candidate.readme_embedding) AND IS_ARRAY(@target_embedding)
        AND LENGTH(candidate.readme_embedding) == 384
        AND LENGTH(@target_embedding) == 384
      ) ? COSINE_SIMILARITY(candidate.readme_embedding, @target_embedding) : 0.0
      LET name_sim = MAX([0.0, 1.0 - (edit_distance / MAX([LENGTH(@target_name), 3.0]))])
      LET combined_score = (cosine_sim * 0.65) + (name_sim * 0.35)
      SORT combined_score DESC
      LIMIT 25
      RETURN {{
        id: candidate._id,
        key: candidate._key,
        ecosystem: candidate.ecosystem,
        name: candidate.name,
        version: candidate.version,
        summary: candidate.summary,
        downloads_30d: candidate.downloads_30d,
        vuln_count: candidate.vuln_count,
        has_install_scripts: candidate.has_install_scripts,
        is_synthetic_typosquat: candidate.is_synthetic_typosquat,
        edit_distance: edit_distance,
        cosine_similarity: ROUND(cosine_sim * 10000) / 10000,
        combined_score: ROUND(combined_score * 10000) / 10000,
        match_source: "arangosearch_levenshtein"
      }}
    """
    candidates_by_id: dict[str, dict[str, Any]] = {}
    for row in db.aql.execute(
        hybrid_aql,
        bind_vars={
            "ecosystem": eco,
            "target_name": norm,
            "target_id": target_id,
            "target_embedding": target_emb,
        },
    ):
        candidates_by_id[row["id"]] = row

    # Secondary vector-index ANN search via idx_readme_vec to catch brandjack/clones beyond edit distance 2
    if has_vec_idx and isinstance(target_emb, list) and len(target_emb) == 384:
        vec_aql = """
        FOR candidate IN packages
          SORT APPROX_NEAR_COSINE(candidate.readme_embedding, @target_embedding) DESC
          LIMIT 12
          RETURN {
            id: candidate._id,
            key: candidate._key,
            ecosystem: candidate.ecosystem,
            name: candidate.name,
            version: candidate.version,
            summary: candidate.summary,
            downloads_30d: candidate.downloads_30d,
            vuln_count: candidate.vuln_count,
            has_install_scripts: candidate.has_install_scripts,
            is_synthetic_typosquat: candidate.is_synthetic_typosquat,
            edit_distance: LEVENSHTEIN_DISTANCE(candidate.name, @target_name),
            cosine_similarity: ROUND(APPROX_NEAR_COSINE(candidate.readme_embedding, @target_embedding) * 10000) / 10000
          }
        """
        try:
            for row in db.aql.execute(
                vec_aql, bind_vars={"target_embedding": target_emb, "target_name": norm}
            ):
                if row["id"] == target_id or row["ecosystem"] != eco:
                    continue
                if row["id"] not in candidates_by_id and (row["cosine_similarity"] or 0) >= 0.72:
                    ed = int(row["edit_distance"])
                    name_sim = max(0.0, 1.0 - (ed / max(len(norm), 3.0)))
                    row["combined_score"] = round(
                        row["cosine_similarity"] * 0.65 + name_sim * 0.35, 4
                    )
                    row["match_source"] = "vector_index_ann"
                    candidates_by_id[row["id"]] = row
        except Exception as exc:
            logger.debug("Vector ANN query skipped/failed: %s", exc)

    target_dl = max(int(target_doc.get("downloads_30d") or 1), 1)
    matches: list[dict[str, Any]] = []
    for cand in candidates_by_id.values():
        cand_dl = max(int(cand.get("downloads_30d") or 1), 1)
        ratio = cand_dl / target_dl
        cos_sim = float(cand.get("cosine_similarity") or 0.0)
        ed = int(cand.get("edit_distance") or 99)

        if target_doc.get("is_synthetic_typosquat") or (ratio >= 20 and cos_sim >= 0.6):
            relationship = "impersonated_target"
        elif cand.get("is_synthetic_typosquat") or (
            ed <= 2 and cos_sim >= 0.6 and ratio <= 0.05
        ) or (ed <= 2 and (cand.get("has_install_scripts") or (cand.get("vuln_count") or 0) > 0)):
            relationship = "suspected_typosquat"
        elif cos_sim >= 0.78:
            relationship = "readme_clone"
        else:
            relationship = "lexical_neighbor"

        cand["relationship"] = relationship
        cand["risk_level"] = compute_risk_level(
            cand, has_typosquat_flag=(relationship == "suspected_typosquat")
        )
        matches.append(cand)

    matches.sort(key=lambda m: (m["combined_score"], m["cosine_similarity"]), reverse=True)

    target_clean = _strip_embedding(target_doc)
    target_is_suspect = bool(target_clean.get("is_synthetic_typosquat")) or any(
        m["relationship"] == "impersonated_target" for m in matches
    )
    target_clean["risk_level"] = compute_risk_level(
        target_clean, has_typosquat_flag=target_is_suspect
    )

    return {
        "target": target_clean,
        "matches": matches,
        "total_matches": len(matches),
        "typosquat_detected": target_is_suspect
        or any(m["relationship"] == "suspected_typosquat" for m in matches),
    }


def analyze_lockfile_packages(
    ecosystem: str,
    direct_deps: list[dict[str, str]],
    db: Optional[StandardDatabase] = None,
) -> dict[str, Any]:
    """Run transitive dependency + OSV + typosquat risk audit over parsed lockfile packages."""
    if not is_arango_live(db):
        store = get_snapshot_store()
        if store is not None:
            return store.analyze_lockfile_packages(ecosystem=ecosystem, direct_deps=direct_deps)
        raise RuntimeError("ArangoDB unavailable")

    if db is None:
        db = get_db()

    findings: list[dict[str, Any]] = []
    all_transitive_risks: list[dict[str, Any]] = []
    seen_trans: set[str] = set()

    for dep in direct_deps:
        name = dep["name"]
        spec = dep.get("spec", "*")
        p_key = make_pkg_key(ecosystem, name)
        pkg = db.collection("packages").get(p_key)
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

        typo_report = get_typosquats(ecosystem, name, db=db) or {"matches": [], "typosquat_detected": False}
        impersonated = [
            m for m in typo_report["matches"] if m["relationship"] == "impersonated_target"
        ]
        suspects = [
            m for m in typo_report["matches"] if m["relationship"] == "suspected_typosquat"
        ]

        # Traverse transitive dependencies up to 3 hops
        trans_aql = """
        FOR v, e, p IN 1..3 OUTBOUND @start_id depends_on
          OPTIONS { uniqueVertices: "global", bfs: true }
          RETURN {
            key: v._key,
            name: v.name,
            version: v.version,
            ecosystem: v.ecosystem,
            vuln_count: v.vuln_count,
            osv_vulns: v.osv_vulns,
            has_install_scripts: v.has_install_scripts,
            is_synthetic_typosquat: v.is_synthetic_typosquat,
            hop: LENGTH(p.edges)
          }
        """
        trans_rows = list(
            db.aql.execute(trans_aql, bind_vars={"start_id": pkg["_id"]})
        )
        trans_issues = []
        for tr in trans_rows:
            tr_risk = compute_risk_level(tr)
            tr["risk_level"] = tr_risk
            if tr_risk != "clean":
                trans_issues.append(tr)
                if tr["key"] not in seen_trans:
                    seen_trans.add(tr["key"])
                    all_transitive_risks.append(tr)

        is_typo = bool(pkg.get("is_synthetic_typosquat")) or len(impersonated) > 0
        risk_level = compute_risk_level(pkg, has_typosquat_flag=is_typo)
        findings.append(
            {
                "key": pkg["_key"],
                "name": pkg["name"],
                "version": pkg.get("version", ""),
                "ecosystem": ecosystem,
                "requested_spec": spec,
                "status": "audited",
                "risk_level": risk_level,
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
