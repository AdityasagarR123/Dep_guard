import type {
  BlastRadiusResponse,
  HealthResponse,
  LockfileScanResponse,
  PackageGraphResponse,
  PackageSummary,
  TyposquatsResponse,
} from "@/types/depguard";

const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:8000";

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, { ...init, cache: "no-store" });
  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      if (body?.detail) detail = String(body.detail);
    } catch {
      // ignore non-json error body
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export async function getHealth(): Promise<HealthResponse> {
  return fetchJson<HealthResponse>(`${API_BASE}/api/health`);
}

export async function searchPackages(
  q: string,
  ecosystem?: "all" | "pypi" | "npm",
  limit = 16
): Promise<{ results: PackageSummary[]; count: number }> {
  const params = new URLSearchParams();
  params.set("q", q);
  params.set("limit", String(limit));
  if (ecosystem && ecosystem !== "all") {
    params.set("ecosystem", ecosystem);
  }
  return fetchJson(`${API_BASE}/api/packages/search?${params.toString()}`);
}

export async function getPackageGraph(
  ecosystem: string,
  name: string,
  depth = 2
): Promise<PackageGraphResponse> {
  return fetchJson<PackageGraphResponse>(
    `${API_BASE}/api/package/${encodeURIComponent(ecosystem)}/${name}/graph?depth=${depth}`
  );
}

export async function getBlastRadius(
  ecosystem: string,
  name: string,
  maxDepth = 5
): Promise<BlastRadiusResponse> {
  return fetchJson<BlastRadiusResponse>(
    `${API_BASE}/api/package/${encodeURIComponent(ecosystem)}/${name}/blast-radius?max_depth=${maxDepth}`
  );
}

export async function getTyposquats(
  ecosystem: string,
  name: string
): Promise<TyposquatsResponse> {
  return fetchJson<TyposquatsResponse>(
    `${API_BASE}/api/package/${encodeURIComponent(ecosystem)}/${name}/typosquats`
  );
}

export async function scanLockfile(file: File): Promise<LockfileScanResponse> {
  const form = new FormData();
  form.append("file", file);
  return fetchJson<LockfileScanResponse>(`${API_BASE}/api/scan/lockfile`, {
    method: "POST",
    body: form,
  });
}
