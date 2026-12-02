# DepGuard — Multi-Model Supply-Chain Security & Dependency Forensics Engine

**DepGuard** models live open-source package ecosystems (**PyPI** & **npm**) inside **ArangoDB 3.12** as a unified Multi-Model Threat Graph combining:

1. **Document Model:** Full package metadata, release timestamps, install-script risk flags, OSV.dev vulnerability advisories (`CVE` / `GHSA` / `MAL`), and 384-dim dense README embeddings (`all-MiniLM-L6-v2`).
2. **Graph Model:** Directed `depends_on` edges for multi-hop transitive blast-radius analysis and `maintained_by` edges for maintainer risk attribution (`supply_chain_graph`).
3. **Hybrid Search (ArangoSearch + Vector Index):** Combining `LEVENSHTEIN_MATCH` fuzzy package-name matching (`pkg_search_view`) with `COSINE_SIMILARITY` / `APPROX_NEAR_COSINE` (`idx_readme_vec`) on README embeddings in AQL to surface typosquatted and cloned packages.

## Quick Start

### 1. Start ArangoDB 3.12
```bash
docker compose up -d
```

### 2. Set up Python Backend & Seed Data
```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# Linux / macOS:
# source .venv/bin/activate

pip install -r backend/requirements.txt
python -m backend.ingest --seed-top --depth 2
uvicorn backend.main:app --host 0.0.0.0 --port 8000
```

### 3. Start Next.js Forensics Dashboard
```bash
cd frontend
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000) to explore dependency graphs, blast radius impact, typosquat radar, and drag-and-drop `requirements.txt` / `package.json` lockfile audits.

## Stop Stack
```bash
docker compose down
```
