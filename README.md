# DepGuard — Multi-Model Supply-Chain Security & Dependency Forensics Engine

**DepGuard** models live open-source package ecosystems (**PyPI** & **npm**) inside **ArangoDB 3.12** as a unified Multi-Model Threat Graph combining:

1. **Document Model:** Full package metadata, release timestamps, install-script risk flags, OSV.dev vulnerability advisories (`CVE` / `GHSA` / `MAL`), and 384-dim dense README embeddings.
2. **Graph Model:** Directed `depends_on` edges for multi-hop transitive blast-radius analysis and `maintained_by` edges for maintainer risk attribution (`supply_chain_graph`).
3. **Hybrid Search (ArangoSearch + Vector Index):** Combining `LEVENSHTEIN_MATCH` fuzzy package-name matching (`pkg_search_view`) with `COSINE_SIMILARITY` / `APPROX_NEAR_COSINE` (`idx_readme_vec`) on README embeddings in AQL to surface typosquatted and cloned packages.

---

## Live Deployment

- **Next.js Frontend (Vercel):** [`https://dep-guard-woad.vercel.app`](https://dep-guard-woad.vercel.app)
- **FastAPI Backend (Render):** [`https://depguard-api.onrender.com`](https://depguard-api.onrender.com)
  - Swagger Docs: [`https://depguard-api.onrender.com/docs`](https://depguard-api.onrender.com/docs)
  - Health endpoint: [`https://depguard-api.onrender.com/api/health`](https://depguard-api.onrender.com/api/health)
  - Note: When `ARANGO_URL` is configured to a live ArangoDB 3.12 instance (`--experimental-vector-index=true`), `/api/health` runs in `arangodb_live` mode; if `ARANGO_URL` is not configured in cloud hosting, the API automatically serves the exported 249-package crawled dataset in `snapshot_fallback` mode with live PyPI/npm/OSV lockfile lookups.

---

## Embedding Model & Observed Statistical Metrics

DepGuard generates semantic package representations locally on CPU (no external paid LLM API required) using **`sentence-transformers/all-MiniLM-L6-v2`**.

### Model Specifications
| Property | Value |
| --- | --- |
| **Model** | `sentence-transformers/all-MiniLM-L6-v2` |
| **Parameters** | `22,713,216` (~22.7M) |
| **Embedding Dimension** | `384` (L2-normalized float32 vectors) |
| **Max Sequence Length** | `256` tokens |
| **Vector Index** | ArangoDB `idx_readme_vec` (FAISS IVF, `metric: "cosine"`, `nLists: 16`) |
| **Input Representation** | `{name}: {summary}\n{description[:1200]}` |
| **Hybrid Ranking Formula** | `0.65 * cosine_similarity + 0.35 * (1 - edit_distance / max(len(target_name), 3))` |

### Typosquat Classification Metrics (Measured on 249-Package Seeded Corpus)
Evaluated across the live `oss_shield` corpus (`245` real PyPI/npm packages + `4` planted cloned-README typosquat test cases) using ArangoSearch `LEVENSHTEIN_MATCH(..., 2, false)` paired with README cosine similarity and download-ratio asymmetry (`impersonated_target` detection):

| Metric | Value | Breakdown |
| --- | --- | --- |
| **Precision** | **0.5714** (57.1%) | `TP = 4`, `FP = 3` |
| **Recall** | **1.0000** (100.0%) | `TP = 4`, `FN = 0` |
| **F1 Score** | **0.7273** (72.7%) | Harmonic mean of Precision & Recall |
| **Specificity** | **0.9878** (98.8%) | `TN = 242` / `245` clean packages |

> **Note on False Positives (`FP = 3`):** In the seeded corpus, 3 legitimate sibling packages (`pypi:gunicorn` vs `uvicorn`, `npm:jwa` vs `jws`, and `npm:@typescript/typescript-linux-arm` vs `@typescript/typescript-linux-arm64`) have edit distance `<= 2` and high README overlap (`0.61`–`0.89`), demonstrating why hybrid lexical + semantic matching flags close ecosystem lookalikes for analyst review.

#### Measured Scores on Synthetic Typosquat Test Cases
| Suspect Package | Impersonated Target | Edit Distance | README Cosine Similarity | Hybrid Combined Score |
| --- | --- | --- | --- | --- |
| `pypi:reqeusts` | `pypi:requests` | `1` | `0.9594` | `0.9298` |
| `pypi:urlllib3` | `pypi:urllib3` | `1` | `0.9948` | `0.9529` |
| `npm:loadsh` | `npm:lodash` | `1` | `0.4876` | `0.6086` |
| `npm:axois` | `npm:axios` | `1` | `0.3973` | `0.5382` |

---

## Local Quick Start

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

## Stop Local Stack
```bash
docker compose down
```
