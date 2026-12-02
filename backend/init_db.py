"""Idempotent ArangoDB schema, named graph, ArangoSearch view, and vector index initializer."""

from __future__ import annotations

import logging
from typing import Optional

from arango.database import StandardDatabase
from arango.exceptions import IndexCreateError

from backend.db import ARANGO_DB, get_db, get_sys_db

logger = logging.getLogger("depguard.init_db")

GRAPH_NAME = "supply_chain_graph"
VIEW_NAME = "pkg_search_view"
VECTOR_INDEX_NAME = "idx_readme_vec"

VERTEX_COLLECTIONS = ("packages", "maintainers")
EDGE_COLLECTIONS = ("depends_on", "maintained_by")


def init_schema(db: Optional[StandardDatabase] = None) -> StandardDatabase:
    """Idempotently create oss_shield, collections, named graph, persistent indexes, and ArangoSearch view."""
    sys_db = get_sys_db()
    if not sys_db.has_database(ARANGO_DB):
        sys_db.create_database(ARANGO_DB)
        logger.info("Created database %s", ARANGO_DB)

    if db is None:
        db = get_db()

    for col_name in VERTEX_COLLECTIONS:
        if not db.has_collection(col_name):
            db.create_collection(col_name)
            logger.info("Created vertex collection %s", col_name)

    for edge_name in EDGE_COLLECTIONS:
        if not db.has_collection(edge_name):
            db.create_collection(edge_name, edge=True)
            logger.info("Created edge collection %s", edge_name)

    if not db.has_graph(GRAPH_NAME):
        db.create_graph(
            GRAPH_NAME,
            edge_definitions=[
                {
                    "edge_collection": "depends_on",
                    "from_vertex_collections": ["packages"],
                    "to_vertex_collections": ["packages"],
                },
                {
                    "edge_collection": "maintained_by",
                    "from_vertex_collections": ["packages"],
                    "to_vertex_collections": ["maintainers"],
                },
            ],
        )
        logger.info("Created named graph %s", GRAPH_NAME)

    packages = db.collection("packages")
    existing_idx_names = {idx.get("name") for idx in packages.indexes()}

    if "idx_pkg_eco_name" not in existing_idx_names:
        packages.add_persistent_index(
            fields=["ecosystem", "name"],
            unique=True,
            name="idx_pkg_eco_name",
        )
        logger.info("Created unique persistent index idx_pkg_eco_name")

    if "idx_pkg_downloads" not in existing_idx_names:
        packages.add_persistent_index(
            fields=["downloads_30d"],
            unique=False,
            name="idx_pkg_downloads",
        )
        logger.info("Created persistent index idx_pkg_downloads")

    existing_views = {v["name"] for v in db.views()}
    if VIEW_NAME not in existing_views:
        db.create_arangosearch_view(
            name=VIEW_NAME,
            properties={
                "links": {
                    "packages": {
                        "includeAllFields": False,
                        "analyzers": ["identity"],
                        "fields": {
                            "name": {"analyzers": ["identity"]},
                            "ecosystem": {"analyzers": ["identity"]},
                            "downloads_30d": {"analyzers": ["identity"]},
                        },
                    }
                }
            },
        )
        logger.info("Created ArangoSearch view %s", VIEW_NAME)

    return db


def ensure_vector_index(
    db: Optional[StandardDatabase] = None, n_lists: int = 16
) -> bool:
    """Create the 384-dim cosine vector index on packages.readme_embedding after sufficient docs exist."""
    if db is None:
        db = get_db()

    packages = db.collection("packages")
    existing_idx_names = {idx.get("name") for idx in packages.indexes()}
    if VECTOR_INDEX_NAME in existing_idx_names:
        logger.info("Vector index %s already exists", VECTOR_INDEX_NAME)
        return True

    cursor = db.aql.execute(
        "FOR p IN packages FILTER IS_ARRAY(p.readme_embedding) AND LENGTH(p.readme_embedding) == 384 RETURN 1",
        count=True,
    )
    vec_count = cursor.count() or 0
    if vec_count < n_lists:
        logger.warning(
            "Skipping vector index %s creation: only %d embedded docs (need >= %d)",
            VECTOR_INDEX_NAME,
            vec_count,
            n_lists,
        )
        return False

    try:
        packages.add_index(
            {
                "type": "vector",
                "name": VECTOR_INDEX_NAME,
                "fields": ["readme_embedding"],
                "params": {
                    "metric": "cosine",
                    "dimension": 384,
                    "nLists": n_lists,
                },
            }
        )
        logger.info(
            "Created vector index %s (dim=384, metric=cosine, nLists=%d) over %d docs",
            VECTOR_INDEX_NAME,
            n_lists,
            vec_count,
        )
        return True
    except IndexCreateError as exc:
        logger.error("Failed to create vector index %s: %s", VECTOR_INDEX_NAME, exc)
        return False


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    database = init_schema()
    ensure_vector_index(database, n_lists=16)
