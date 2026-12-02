"use client";

import React, { useRef, useState } from "react";
import {
  AlertOctagon,
  ArrowUpRight,
  CheckCircle2,
  FileCode2,
  Loader2,
  ShieldAlert,
  Terminal,
  Upload,
  X,
} from "lucide-react";
import { scanLockfile } from "@/lib/api";
import type { LockfileScanResponse, RiskLevel } from "@/types/depguard";

interface LockfileDropzoneProps {
  open: boolean;
  onClose: () => void;
  onInspectPackage: (ecosystem: string, name: string) => void;
}

const SAMPLE_REQUIREMENTS = `fastapi>=0.115.0
reqeusts==2.32.3
urllib3>=2.0.0
pydantic>=2.7.0
`;

const SAMPLE_PACKAGE_JSON = `{
  "name": "sample-webapp",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.19.2",
    "loadsh": "^4.17.21",
    "axios": "^1.7.7"
  }
}`;

function RiskBadge({ risk }: { risk: RiskLevel }) {
  if (risk === "typosquat") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full tidewell-gradient px-2.5 py-0.5 font-mono text-[10px] font-semibold text-white">
        <AlertOctagon className="h-3 w-3" /> Typosquat
      </span>
    );
  }
  if (risk === "vulnerable") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-[#FFE9EC] dark:bg-[#C92A42]/25 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-[#C92A42] dark:text-[#FF9AA7]">
        <ShieldAlert className="h-3 w-3" /> OSV Risk
      </span>
    );
  }
  if (risk === "install_script") {
    return (
      <span className="inline-flex items-center gap-1 rounded-full bg-[#FFF1E8] dark:bg-[#FF7A59]/20 px-2.5 py-0.5 font-mono text-[10px] font-semibold text-[#B7561F] dark:text-[#FFB48A]">
        <Terminal className="h-3 w-3" /> Install Hook
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded-full bg-[#E7F8EE] dark:bg-[#13864A]/20 px-2.5 py-0.5 font-mono text-[10px] font-medium text-[#13864A] dark:text-[#8CF0B4]">
      <CheckCircle2 className="h-3 w-3" /> Clean
    </span>
  );
}

export function LockfileDropzone({
  open,
  onClose,
  onInspectPackage,
}: LockfileDropzoneProps) {
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [dragging, setDragging] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState<LockfileScanResponse | null>(null);

  if (!open) return null;

  async function runScan(file: File) {
    setLoading(true);
    setError(null);
    try {
      const res = await scanLockfile(file);
      setReport(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to scan lockfile");
    } finally {
      setLoading(false);
    }
  }

  function handleFiles(files: FileList | null) {
    if (!files || files.length === 0) return;
    void runScan(files[0]);
  }

  function runSample(filename: string, content: string) {
    const blob = new Blob([content], { type: "text/plain" });
    const file = new File([blob], filename, { type: "text/plain" });
    void runScan(file);
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-[#0B1220]/55 p-4 backdrop-blur-md">
      <div className="relative flex max-h-[88vh] w-full max-w-3xl flex-col overflow-hidden rounded-3xl border border-[#0B1220]/10 dark:border-white/15 bg-white dark:bg-[#141D2E] shadow-2xl">
        {/* Modal Header */}
        <div className="flex items-center justify-between border-b border-[#0B1220]/[0.08] dark:border-white/10 px-6 py-4">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-2xl bg-[#EEF0FF] dark:bg-[#5B4BFF]/25 text-[#3B45FF] dark:text-[#B8BCFF]">
              <FileCode2 className="h-5 w-5" />
            </div>
            <div>
              <h2 className="text-base font-bold tracking-[-0.02em] text-[#0B1220] dark:text-white">
                Lockfile Supply-Chain Scanner
              </h2>
              <p className="text-xs text-[#6B6B78] dark:text-white/60">
                Upload requirements.txt or package.json for live ingestion, OSV
                auditing, and typosquat detection.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="rounded-full border border-[#0B1220]/10 dark:border-white/15 p-2 text-[#5B5B6B] dark:text-white/70 hover:bg-[#F6F6F3] dark:hover:bg-white/10 transition"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Modal Content */}
        <div className="flex-1 overflow-y-auto p-6 space-y-5 tidewell-stage">
          {/* Rounded Dropzone */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setDragging(true);
            }}
            onDragLeave={() => setDragging(false)}
            onDrop={(e) => {
              e.preventDefault();
              setDragging(false);
              handleFiles(e.dataTransfer.files);
            }}
            onClick={() => inputRef.current?.click()}
            className={`flex cursor-pointer flex-col items-center justify-center rounded-3xl border-2 border-dashed px-6 py-9 text-center transition ${
              dragging
                ? "border-[#5B4BFF] bg-[#EEF0FF]/70 dark:bg-[#5B4BFF]/15"
                : "border-[#0B1220]/15 dark:border-white/20 hover:border-[#5B4BFF] bg-white/90 dark:bg-[#0E1522]/75"
            }`}
          >
            <input
              ref={inputRef}
              type="file"
              accept=".txt,.json"
              className="hidden"
              onChange={(e) => handleFiles(e.target.files)}
            />
            {loading ? (
              <>
                <Loader2 className="h-8 w-8 animate-spin text-[#5B4BFF]" />
                <p className="mt-2.5 text-sm font-medium text-[#0B1220] dark:text-white">
                  Crawling missing packages, querying OSV.dev & computing embeddings...
                </p>
              </>
            ) : (
              <>
                <div className="flex h-12 w-12 items-center justify-center rounded-2xl bg-[#EEF0FF] dark:bg-[#5B4BFF]/25 text-[#5B4BFF] dark:text-[#B8BCFF]">
                  <Upload className="h-5 w-5" />
                </div>
                <p className="mt-3 text-sm font-semibold tracking-[-0.015em] text-[#0B1220] dark:text-white">
                  Drop requirements.txt or package.json here, or click to browse
                </p>
                <p className="mt-1 text-xs text-[#6B6B78] dark:text-white/60">
                  Unseen packages are crawled on the fly from PyPI / npm and indexed in ArangoDB
                </p>
              </>
            )}
          </div>

          {/* Quick sample pills */}
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="font-mono text-[11px] uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
              Sample manifests:
            </span>
            <button
              type="button"
              disabled={loading}
              onClick={() => runSample("requirements.txt", SAMPLE_REQUIREMENTS)}
              className="rounded-full border border-[#0B1220]/12 dark:border-white/15 bg-white dark:bg-[#0E1522] hover:border-[#5B4BFF] px-3.5 py-1.5 font-mono text-[11px] font-medium text-[#0B1220] dark:text-white transition"
            >
              requirements.txt (with reqeusts)
            </button>
            <button
              type="button"
              disabled={loading}
              onClick={() => runSample("package.json", SAMPLE_PACKAGE_JSON)}
              className="rounded-full border border-[#0B1220]/12 dark:border-white/15 bg-white dark:bg-[#0E1522] hover:border-[#5B4BFF] px-3.5 py-1.5 font-mono text-[11px] font-medium text-[#0B1220] dark:text-white transition"
            >
              package.json (with loadsh)
            </button>
          </div>

          {error && (
            <div className="rounded-2xl border border-[#C92A42]/30 bg-[#FFE9EC] dark:bg-[#C92A42]/20 p-3.5 text-xs text-[#C92A42] dark:text-[#FF9AA7]">
              {error}
            </div>
          )}

          {/* Scan Report */}
          {report && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-white dark:bg-[#0E1522]/85 p-3.5">
                  <div className="font-mono text-[10px] uppercase text-[#6B6B78] dark:text-white/55">
                    Direct Deps
                  </div>
                  <div className="mt-1 text-2xl font-bold tracking-[-0.03em]">
                    {report.direct_count}
                  </div>
                </div>
                <div className="rounded-2xl border border-[#5B4BFF]/25 bg-[#EEF0FF]/70 dark:bg-[#5B4BFF]/15 p-3.5">
                  <div className="font-mono text-[10px] uppercase text-[#3B45FF] dark:text-[#B8BCFF]">
                    Typosquats
                  </div>
                  <div className="mt-1 text-2xl font-bold tracking-[-0.03em] text-[#3B45FF] dark:text-[#B8BCFF]">
                    {report.summary.typosquat_suspects}
                  </div>
                </div>
                <div className="rounded-2xl border border-[#C92A42]/20 bg-[#FFE9EC]/75 dark:bg-[#C92A42]/15 p-3.5">
                  <div className="font-mono text-[10px] uppercase text-[#C92A42] dark:text-[#FF9AA7]">
                    OSV Vulns
                  </div>
                  <div className="mt-1 text-2xl font-bold tracking-[-0.03em] text-[#C92A42] dark:text-[#FF9AA7]">
                    {report.summary.critical_vulns}
                  </div>
                </div>
                <div className="rounded-2xl border border-[#FFB48A] bg-[#FFF1E8]/80 dark:border-[#FF7A59]/30 dark:bg-[#FF7A59]/15 p-3.5">
                  <div className="font-mono text-[10px] uppercase text-[#B7561F] dark:text-[#FFB48A]">
                    Install Hooks
                  </div>
                  <div className="mt-1 text-2xl font-bold tracking-[-0.03em] text-[#B7561F] dark:text-[#FFB48A]">
                    {report.summary.install_script_pkgs}
                  </div>
                </div>
              </div>

              <div className="space-y-2.5">
                {report.findings.map((f) => (
                  <div
                    key={`${f.ecosystem}:${f.name}`}
                    className="flex flex-col gap-3 rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-white dark:bg-[#0E1522]/85 p-4 sm:flex-row sm:items-center sm:justify-between tidewell-card"
                  >
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-sm text-[#0B1220] dark:text-white">
                          {f.name}
                        </span>
                        <span className="font-mono text-xs text-[#6B6B78] dark:text-white/55">
                          {f.requested_spec}
                        </span>
                        <RiskBadge risk={f.risk_level} />
                      </div>
                      {f.typosquat_alerts.length > 0 && (() => {
                        const alert = f.typosquat_alerts[0];
                        const isImpersonating =
                          alert.relationship === "impersonated_target";
                        return (
                          <p
                            className={`mt-1.5 text-xs ${
                              isImpersonating
                                ? "font-medium text-[#3B45FF] dark:text-[#B8BCFF]"
                                : "text-[#B7561F] dark:text-[#FFB48A]"
                            }`}
                          >
                            {isImpersonating
                              ? "Impersonates "
                              : "Known lookalike typosquat exists: "}
                            <span className="font-mono font-semibold">
                              {alert.name}
                            </span>{" "}
                            (edit distance {alert.edit_distance},{" "}
                            {Math.round(alert.cosine_similarity * 100)}% README
                            match)
                          </p>
                        );
                      })()}
                      {f.transitive_issues.length > 0 && (
                        <p className="mt-1 font-mono text-[11px] text-[#6B6B78] dark:text-white/55">
                          {f.transitive_issues.length} transitive risk(s):{" "}
                          {f.transitive_issues
                            .slice(0, 3)
                            .map((t) => `${t.name}@hop${t.hop}`)
                            .join(", ")}
                        </p>
                      )}
                    </div>

                    {f.status === "audited" && (
                      <button
                        type="button"
                        onClick={() => {
                          onInspectPackage(f.ecosystem, f.name);
                          onClose();
                        }}
                        className="inline-flex shrink-0 items-center gap-1 rounded-full bg-[#0B1220] dark:bg-white px-3.5 py-1.5 text-xs font-semibold text-white dark:text-[#0B1220] hover:opacity-90 transition"
                      >
                        <span>Inspect Graph</span>
                        <ArrowUpRight className="h-3.5 w-3.5" />
                      </button>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
