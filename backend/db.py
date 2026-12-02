"""ArangoDB connection helpers and key-normalization utilities for DepGuard."""

from __future__ import annotations

import os
import re
from functools import lru_cache

from arango import ArangoClient
from arango.database import StandardDatabase

ARANGO_URL = os.getenv("ARANGO_URL", "http://localhost:8529")
ARANGO_USER = os.getenv("ARANGO_USER", "root")
ARANGO_PASSWORD = os.getenv("ARANGO_PASSWORD", "rootpass")
ARANGO_DB = os.getenv("ARANGO_DB", "oss_shield")

_KEY_UNSAFE_RE = re.compile(r"[^a-zA-Z0-9_\-:.@()+,=;$!*'%]+")


@lru_cache(maxsize=1)
def get_client() -> ArangoClient:
    """Return a singleton ArangoClient instance."""
    return ArangoClient(hosts=ARANGO_URL)


def get_sys_db() -> StandardDatabase:
    """Connect to the _system database using root credentials."""
    return get_client().db("_system", username=ARANGO_USER, password=ARANGO_PASSWORD)


@lru_cache(maxsize=1)
def get_db() -> StandardDatabase:
    """Return a cached handle to the oss_shield database."""
    return get_client().db(ARANGO_DB, username=ARANGO_USER, password=ARANGO_PASSWORD)


def sanitize_key(raw: str) -> str:
    """Convert an arbitrary identifier into a valid ArangoDB _key."""
    cleaned = raw.strip().replace("/", "__").replace(" ", "_")
    cleaned = _KEY_UNSAFE_RE.sub("_", cleaned)
    return cleaned[:240] or "unknown"


def make_pkg_key(ecosystem: str, name: str) -> str:
    """Build a deterministic _key for a package document."""
    return sanitize_key(f"{ecosystem.lower()}:{name}")


def make_maintainer_key(ecosystem: str, identifier: str) -> str:
    """Build a deterministic _key for a maintainer document."""
    return sanitize_key(f"{ecosystem.lower()}:{identifier.lower()}")
