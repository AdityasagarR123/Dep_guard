"use client";

import React, { useState } from "react";
import {
  AlertOctagon,
  ArrowUpRight,
  GitBranch,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  UserCheck,
} from "lucide-react";
import type {
  BlastRadiusResponse,
  PackageSummary,
  TyposquatsResponse,
} from "@/types/depguard";

interface PackageForensicsPanelProps {
  pkg: PackageSummary | null;
  blastRadius: BlastRadiusResponse | null;
  typosquats: TyposquatsResponse | null;
  loading: boolean;
  onSelectPackage: (ecosystem: string, name: string) => void;
}

type TabKey = "overview" | "blast" | "typosquat";

function formatDownloads(n: number | undefined): string {
  if (!n) return "0";
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

const REL_LABELS: Record<
  string,
  { text: string; classes: string }
> = {
  impersonated_target: {
    text: "Impersonated Target",
    classes: "bg-[#EEF0FF] text-[#3B45FF] dark:bg-[#5B4BFF]/25 dark:text-[#B8BCFF]",
  },
  suspected_typosquat: {
    text: "Suspected Typosquat",
    classes: "tidewell-gradient text-white font-semibold",
  },
  readme_clone: {
    text: "README Clone",
    classes: "bg-[#FFF1E8] text-[#B7561F] dark:bg-[#FF7A59]/20 dark:text-[#FFB48A]",
  },
  lexical_neighbor: {
    text: "Lexical Neighbor",
    classes: "bg-[#EAEAEE] text-[#5B5B6B] dark:bg-white/10 dark:text-white/70",
  },
};

export function PackageForensicsPanel({
  pkg,
  blastRadius,
  typosquats,
  loading,
  onSelectPackage,
}: PackageForensicsPanelProps) {
  const [activeTab, setActiveTab] = useState<TabKey>("overview");

  if (!pkg) {
    return (
      <aside className="flex h-full items-center justify-center border-l border-[#0B1220]/[0.08] dark:border-white/10 bg-white dark:bg-[#141D2E] p-6 text-sm text-[#6B6B78] dark:text-white/60">
        Select a package node to inspect forensics.
      </aside>
    );
  }

  const vulns = pkg.osv_vulns || [];
  const maintainers = pkg.maintainers || [];
  const typoCount = typosquats?.matches?.length || 0;
  const exposedCount = blastRadius?.total_exposed_packages || 0;

  return (
    <aside className="flex h-full flex-col border-l border-[#0B1220]/[0.08] dark:border-white/10 bg-white/95 dark:bg-[#141D2E]/95 backdrop-blur-xl">
      {/* Editorial Header */}
      <div className="border-b border-[#0B1220]/[0.08] dark:border-white/10 px-5 py-4">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <span className="rounded-full bg-[#EEF0FF] dark:bg-[#5B4BFF]/25 px-2.5 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-[#3B45FF] dark:text-[#B8BCFF]">
              {pkg.ecosystem}
            </span>
            <h2 className="truncate text-lg font-bold tracking-[-0.025em] text-[#0B1220] dark:text-white">
              {pkg.name}
            </h2>
          </div>
          <span className="shrink-0 rounded-full bg-[#F6F6F3] dark:bg-white/10 px-2.5 py-0.5 font-mono text-[11px] font-medium text-[#5B5B6B] dark:text-white/80">
            v{pkg.version || "0.0.0"}
          </span>
        </div>
        <p className="mt-1.5 line-clamp-2 text-xs leading-relaxed text-[#0B1220]/70 dark:text-white/65">
          {pkg.summary || "No package summary provided."}
        </p>

        {/* Pill Segmented Tabs (Tidewell billing-toggle motif) */}
        <div className="mt-4 grid grid-cols-3 gap-1 rounded-full bg-[#F6F6F3] dark:bg-[#0E1522] p-1 border border-[#0B1220]/[0.06] dark:border-white/10">
          <button
            type="button"
            onClick={() => setActiveTab("overview")}
            className={`flex items-center justify-center gap-1.5 rounded-full py-1.5 text-xs font-medium transition ${
              activeTab === "overview"
                ? "bg-[#0B1220] text-white dark:bg-white dark:text-[#0B1220] shadow-sm"
                : "text-[#5B5B6B] dark:text-white/65 hover:text-[#0B1220] dark:hover:text-white"
            }`}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            <span>Overview</span>
            {vulns.length > 0 && (
              <span className="rounded-full bg-[#FF7A59] px-1.5 py-0.5 font-mono text-[10px] text-white leading-none">
                {vulns.length}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("blast")}
            className={`flex items-center justify-center gap-1.5 rounded-full py-1.5 text-xs font-medium transition ${
              activeTab === "blast"
                ? "bg-[#0B1220] text-white dark:bg-white dark:text-[#0B1220] shadow-sm"
                : "text-[#5B5B6B] dark:text-white/65 hover:text-[#0B1220] dark:hover:text-white"
            }`}
          >
            <GitBranch className="h-3.5 w-3.5" />
            <span>Blast</span>
            <span className="rounded-full bg-black/10 dark:bg-white/15 px-1.5 py-0.5 font-mono text-[10px] leading-none">
              {exposedCount}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("typosquat")}
            className={`flex items-center justify-center gap-1.5 rounded-full py-1.5 text-xs font-medium transition ${
              activeTab === "typosquat"
                ? "bg-[#0B1220] text-white dark:bg-white dark:text-[#0B1220] shadow-sm"
                : "text-[#5B5B6B] dark:text-white/65 hover:text-[#0B1220] dark:hover:text-white"
            }`}
          >
            <Radar className="h-3.5 w-3.5" />
            <span>Radar</span>
            {typoCount > 0 && (
              <span
                className={`rounded-full px-1.5 py-0.5 font-mono text-[10px] leading-none ${
                  typosquats?.typosquat_detected
                    ? "tidewell-gradient text-white font-semibold"
                    : "bg-black/10 dark:bg-white/15"
                }`}
              >
                {typoCount}
              </span>
            )}
          </button>
        </div>
      </div>

      {/* Scrollable Body */}
      <div className="flex-1 overflow-y-auto p-5 space-y-5">
        {loading && (
          <div className="rounded-2xl bg-[#EEF0FF] dark:bg-[#5B4BFF]/20 px-3.5 py-2.5 font-mono text-[11px] text-[#3B45FF] dark:text-[#B8BCFF]">
            Querying ArangoDB multi-model index...
          </div>
        )}

        {activeTab === "overview" && (
          <>
            {/* Rounded KPI Cards */}
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-[#0E1522]/70 p-3.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                  30d Downloads
                </div>
                <div className="mt-1 text-2xl font-bold tracking-[-0.03em] text-[#0B1220] dark:text-white">
                  {formatDownloads(pkg.downloads_30d)}
                </div>
              </div>
              <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-[#0E1522]/70 p-3.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                  Release Date
                </div>
                <div className="mt-2 truncate font-mono text-xs font-medium text-[#0B1220] dark:text-white">
                  {pkg.release_timestamp
                    ? pkg.release_timestamp.slice(0, 10)
                    : "Unknown"}
                </div>
              </div>
            </div>

            {/* Install-script status card */}
            <div
              className={`rounded-2xl border p-4 ${
                pkg.has_install_scripts
                  ? "border-[#FFB48A] bg-[#FFF1E8] text-[#B7561F] dark:border-[#FF7A59]/45 dark:bg-[#FF7A59]/15 dark:text-[#FFB48A]"
                  : "border-[#13864A]/20 bg-[#E7F8EE] text-[#13864A] dark:border-[#8CF0B4]/25 dark:bg-[#13864A]/15 dark:text-[#8CF0B4]"
              }`}
            >
              <div className="flex items-center gap-2 text-xs font-semibold">
                {pkg.has_install_scripts ? (
                  <>
                    <Terminal className="h-4 w-4 shrink-0" />
                    <span>Install-Time Code Execution Flagged</span>
                  </>
                ) : (
                  <>
                    <ShieldCheck className="h-4 w-4 shrink-0" />
                    <span>No Install-Time Hook Detected</span>
                  </>
                )}
              </div>
              {pkg.has_install_scripts && pkg.install_script_details && (
                <p className="mt-2 rounded-xl bg-white/60 dark:bg-black/25 p-2.5 font-mono text-[11px] break-words">
                  {pkg.install_script_details}
                </p>
              )}
            </div>

            {/* Maintainers */}
            <div>
              <h3 className="flex items-center gap-1.5 font-mono text-[10px] font-medium uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                <UserCheck className="h-3.5 w-3.5" />
                Maintainers ({maintainers.length})
              </h3>
              <div className="mt-2 flex flex-wrap gap-1.5">
                {maintainers.length > 0 ? (
                  maintainers.map((m) => (
                    <span
                      key={m.key}
                      className="rounded-full border border-[#0B1220]/10 dark:border-white/15 bg-[#F8F8F6] dark:bg-white/[0.06] px-3 py-1 text-xs font-medium text-[#0B1220] dark:text-white/85"
                    >
                      {m.name}
                    </span>
                  ))
                ) : (
                  <span className="text-xs text-[#6B6B78] dark:text-white/55">
                    No maintainer records linked.
                  </span>
                )}
              </div>
            </div>

            {/* OSV Advisories */}
            <div>
              <h3 className="flex items-center gap-1.5 font-mono text-[10px] font-medium uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                <ShieldAlert className="h-3.5 w-3.5" />
                OSV.dev Advisories ({vulns.length})
              </h3>
              <div className="mt-2 space-y-2.5">
                {vulns.length === 0 ? (
                  <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-white/[0.03] p-3.5 text-xs text-[#6B6B78] dark:text-white/60">
                    No known OSV advisories for this version.
                  </div>
                ) : (
                  vulns.map((v) => (
                    <a
                      key={v.id}
                      href={v.url}
                      target="_blank"
                      rel="noreferrer"
                      className="block rounded-2xl border border-[#C92A42]/25 bg-[#FFF5F6] hover:bg-[#FFEBF0] dark:border-[#FF7A59]/35 dark:bg-[#2A171F] dark:hover:bg-[#341C26] p-3.5 transition"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-xs font-semibold text-[#C92A42] dark:text-[#FF9AA7]">
                          {v.id}
                        </span>
                        <div className="flex items-center gap-1.5">
                          <span className="rounded-full bg-[#C92A42]/10 dark:bg-[#C92A42]/30 px-2 py-0.5 font-mono text-[10px] font-semibold text-[#C92A42] dark:text-[#FF9AA7]">
                            {v.severity}
                          </span>
                          <ArrowUpRight className="h-3.5 w-3.5 text-[#6B6B78] dark:text-white/50" />
                        </div>
                      </div>
                      <p className="mt-1.5 text-xs text-[#0B1220]/75 dark:text-white/75 line-clamp-2">
                        {v.summary}
                      </p>
                      {v.aliases && v.aliases.length > 0 && (
                        <div className="mt-2 flex flex-wrap gap-1">
                          {v.aliases.map((alias) => (
                            <span
                              key={alias}
                              className="rounded-full bg-white/80 dark:bg-white/10 px-2 py-0.5 font-mono text-[10px] text-[#5B5B6B] dark:text-white/70"
                            >
                              {alias}
                            </span>
                          ))}
                        </div>
                      )}
                    </a>
                  ))
                )}
              </div>
            </div>
          </>
        )}

        {activeTab === "blast" && (
          <>
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-[#0E1522]/70 p-3.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                  Exposed Packages
                </div>
                <div className="mt-1 text-2xl font-bold tracking-[-0.03em] text-[#5B4BFF] dark:text-[#9CA3FF]">
                  {blastRadius?.total_exposed_packages ?? 0}
                </div>
              </div>
              <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-[#0E1522]/70 p-3.5">
                <div className="font-mono text-[10px] uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                  Exposed 30d Reach
                </div>
                <div className="mt-1 text-2xl font-bold tracking-[-0.03em] text-[#0B1220] dark:text-white">
                  {formatDownloads(blastRadius?.total_exposed_downloads_30d)}
                </div>
              </div>
            </div>

            {blastRadius && Object.keys(blastRadius.by_hop).length > 0 ? (
              <div className="space-y-4">
                {Object.entries(blastRadius.by_hop).map(([hop, deps]) => (
                  <div key={hop}>
                    <div className="flex items-center justify-between border-b border-[#0B1220]/[0.08] dark:border-white/10 pb-1.5 font-mono text-[11px] text-[#6B6B78] dark:text-white/55">
                      <span>HOP {hop} DEPENDENTS</span>
                      <span>{deps.length} pkgs</span>
                    </div>
                    <div className="mt-2.5 flex flex-wrap gap-1.5">
                      {deps.map((dep) => (
                        <button
                          key={dep.id}
                          type="button"
                          onClick={() => onSelectPackage(dep.ecosystem, dep.name)}
                          className="rounded-full border border-[#0B1220]/10 dark:border-white/15 bg-[#F8F8F6] dark:bg-white/[0.06] hover:border-[#5B4BFF] px-3 py-1 text-xs font-medium text-[#0B1220] dark:text-white transition"
                        >
                          {dep.name}
                          <span className="ml-1.5 font-mono text-[10px] text-[#6B6B78] dark:text-white/55">
                            {formatDownloads(dep.downloads_30d)}
                          </span>
                        </button>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 p-4 text-xs text-[#6B6B78] dark:text-white/60">
                No downstream dependents found in the seeded graph within 5 hops.
              </div>
            )}
          </>
        )}

        {activeTab === "typosquat" && (
          <>
            {typosquats?.typosquat_detected && (
              <div className="rounded-2xl border border-[#FFB48A] bg-[#FFF1E8] dark:border-[#FF7A59]/40 dark:bg-[#FF7A59]/15 p-4 text-xs text-[#B7561F] dark:text-[#FFB48A] flex items-start gap-2.5">
                <AlertOctagon className="h-4 w-4 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold">
                    High-Confidence Typosquat / Clone Signal
                  </div>
                  <p className="mt-1 opacity-90 leading-relaxed">
                    ArangoSearch Levenshtein matching paired with 384-dim README
                    cosine similarity flagged near-identical metadata.
                  </p>
                </div>
              </div>
            )}

            <div className="space-y-3">
              {typosquats && typosquats.matches.length > 0 ? (
                typosquats.matches.map((m) => {
                  const rel = REL_LABELS[m.relationship] || REL_LABELS.lexical_neighbor;
                  const cosPct = Math.max(
                    0,
                    Math.min(100, Math.round(m.cosine_similarity * 100))
                  );
                  return (
                    <div
                      key={m.id}
                      onClick={() => onSelectPackage(m.ecosystem, m.name)}
                      className="cursor-pointer rounded-2xl border border-[#0B1220]/10 dark:border-white/15 bg-white dark:bg-[#0E1522]/80 hover:border-[#5B4BFF] p-4 tidewell-card transition"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-sm tracking-[-0.015em] text-[#0B1220] dark:text-white">
                          {m.name}
                        </span>
                        <span
                          className={`rounded-full px-2.5 py-0.5 font-mono text-[10px] ${rel.classes}`}
                        >
                          {rel.text}
                        </span>
                      </div>

                      <div className="mt-2.5 grid grid-cols-3 gap-2 font-mono text-[11px] text-[#6B6B78] dark:text-white/60">
                        <div>
                          Edit:{" "}
                          <span className="font-semibold text-[#0B1220] dark:text-white">
                            {m.edit_distance}
                          </span>
                        </div>
                        <div>
                          Cosine:{" "}
                          <span className="font-semibold text-[#3B45FF] dark:text-[#B8BCFF]">
                            {cosPct}%
                          </span>
                        </div>
                        <div className="text-right">
                          {formatDownloads(m.downloads_30d)}/mo
                        </div>
                      </div>

                      {/* Rounded Tidewell Indigo-to-Coral Gradient Bar */}
                      <div className="mt-3 h-2 w-full overflow-hidden rounded-full bg-[#EAEAEE] dark:bg-white/10">
                        <div
                          className="h-full rounded-full tidewell-gradient transition-all"
                          style={{ width: `${cosPct}%` }}
                        />
                      </div>
                    </div>
                  );
                })
              ) : (
                <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 p-4 text-xs text-[#6B6B78] dark:text-white/60">
                  No Levenshtein (distance ≤ 2) or high-similarity README clones
                  detected for {pkg.name}.
                </div>
              )}
            </div>
          </>
        )}
      </div>
    </aside>
  );
}
