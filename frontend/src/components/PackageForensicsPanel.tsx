"use client";

import React, { useState } from "react";
import {
  AlertOctagon,
  ArrowUpRight,
  Columns2,
  ExternalLink,
  GitBranch,
  Maximize2,
  Minimize2,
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

export type PanelMode = "split" | "wide" | "full";

interface PackageForensicsPanelProps {
  pkg: PackageSummary | null;
  blastRadius: BlastRadiusResponse | null;
  typosquats: TyposquatsResponse | null;
  loading: boolean;
  panelMode: PanelMode;
  onChangePanelMode: (mode: PanelMode) => void;
  onSelectPackage: (ecosystem: string, name: string) => void;
}

type TabKey = "overview" | "blast" | "typosquat";

function formatDownloads(n: number | undefined): string {
  if (!n) return "0";
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}K`;
  return String(n);
}

const REL_LABELS: Record<string, { text: string; classes: string }> = {
  impersonated_target: {
    text: "Impersonated Target",
    classes:
      "bg-[#EEF0FF] text-[#3B45FF] dark:bg-[#5B4BFF]/25 dark:text-[#B8BCFF]",
  },
  suspected_typosquat: {
    text: "Suspected Typosquat",
    classes: "tidewell-gradient text-white font-semibold",
  },
  readme_clone: {
    text: "README Clone",
    classes:
      "bg-[#FFF1E8] text-[#B7561F] dark:bg-[#FF7A59]/20 dark:text-[#FFB48A]",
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
  panelMode,
  onChangePanelMode,
  onSelectPackage,
}: PackageForensicsPanelProps) {
  const [activeTab, setActiveTab] = useState<TabKey>("overview");

  if (!pkg) {
    return (
      <aside className="flex h-full min-h-[280px] items-center justify-center border-t lg:border-t-0 lg:border-l border-[#0B1220]/[0.08] dark:border-white/10 bg-white dark:bg-[#141D2E] p-8 text-sm text-[#6B6B78] dark:text-white/60">
        Select a package node to inspect forensics.
      </aside>
    );
  }

  const vulns = pkg.osv_vulns || [];
  const maintainers = pkg.maintainers || [];
  const typoCount = typosquats?.matches?.length || 0;
  const exposedCount = blastRadius?.total_exposed_packages || 0;
  const isExpanded = panelMode !== "split";

  return (
    <aside className="flex h-full flex-col border-t lg:border-t-0 lg:border-l border-[#0B1220]/[0.08] dark:border-white/10 bg-white/95 dark:bg-[#141D2E]/95 backdrop-blur-xl">
      {/* Editorial Header */}
      <div className="shrink-0 border-b border-[#0B1220]/[0.08] dark:border-white/10 px-6 py-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <span className="rounded-full bg-[#EEF0FF] dark:bg-[#5B4BFF]/25 px-3 py-0.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#3B45FF] dark:text-[#B8BCFF]">
              {pkg.ecosystem}
            </span>
            <h2 className="truncate text-xl font-bold tracking-[-0.025em] text-[#0B1220] dark:text-white">
              {pkg.name}
            </h2>
            <span className="shrink-0 rounded-full bg-[#F6F6F3] dark:bg-white/10 px-2.5 py-0.5 font-mono text-xs font-medium text-[#5B5B6B] dark:text-white/80">
              v{pkg.version || "0.0.0"}
            </span>
          </div>

          {/* Panel Width / Expand Controls */}
          <div className="hidden lg:flex items-center gap-1 rounded-full border border-[#0B1220]/10 dark:border-white/15 bg-[#F6F6F3] dark:bg-[#0E1522] p-0.5">
            <button
              type="button"
              title="Default split view"
              onClick={() => onChangePanelMode("split")}
              className={`rounded-full px-2.5 py-1 text-[11px] font-medium transition ${
                panelMode === "split"
                  ? "bg-[#0B1220] text-white dark:bg-white dark:text-[#0B1220]"
                  : "text-[#5B5B6B] dark:text-white/65 hover:text-[#0B1220] dark:hover:text-white"
              }`}
            >
              Split
            </button>
            <button
              type="button"
              title="Wide inspector view"
              onClick={() => onChangePanelMode("wide")}
              className={`flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium transition ${
                panelMode === "wide"
                  ? "bg-[#0B1220] text-white dark:bg-white dark:text-[#0B1220]"
                  : "text-[#5B5B6B] dark:text-white/65 hover:text-[#0B1220] dark:hover:text-white"
              }`}
            >
              <Columns2 className="h-3 w-3" />
              <span>Wide</span>
            </button>
            <button
              type="button"
              title={
                panelMode === "full"
                  ? "Restore graph + inspector"
                  : "Expand inspector full screen"
              }
              onClick={() =>
                onChangePanelMode(panelMode === "full" ? "split" : "full")
              }
              className={`flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-medium transition ${
                panelMode === "full"
                  ? "bg-[#5B4BFF] text-white"
                  : "text-[#5B5B6B] dark:text-white/65 hover:text-[#0B1220] dark:hover:text-white"
              }`}
            >
              {panelMode === "full" ? (
                <>
                  <Minimize2 className="h-3 w-3" />
                  <span>Show Graph</span>
                </>
              ) : (
                <>
                  <Maximize2 className="h-3 w-3" />
                  <span>Full</span>
                </>
              )}
            </button>
          </div>
        </div>

        <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
          <p
            className={`text-[13px] leading-relaxed text-[#0B1220]/75 dark:text-white/75 ${
              isExpanded ? "" : "line-clamp-3"
            }`}
          >
            {pkg.summary || "No package summary provided."}
          </p>
          {pkg.homepage && (
            <a
              href={pkg.homepage}
              target="_blank"
              rel="noreferrer"
              className="inline-flex shrink-0 items-center gap-1 rounded-full border border-[#0B1220]/10 dark:border-white/15 px-2.5 py-1 font-mono text-[11px] text-[#3B45FF] dark:text-[#B8BCFF] hover:border-[#5B4BFF] transition"
            >
              <span>Registry</span>
              <ExternalLink className="h-3 w-3" />
            </a>
          )}
        </div>

        {/* Pill Segmented Tabs */}
        <div className="mt-4 grid grid-cols-3 gap-1.5 rounded-full bg-[#F6F6F3] dark:bg-[#0E1522] p-1 border border-[#0B1220]/[0.06] dark:border-white/10">
          <button
            type="button"
            onClick={() => setActiveTab("overview")}
            className={`flex items-center justify-center gap-1.5 rounded-full py-2 text-xs sm:text-[13px] font-semibold transition ${
              activeTab === "overview"
                ? "bg-[#0B1220] text-white dark:bg-white dark:text-[#0B1220] shadow-sm"
                : "text-[#5B5B6B] dark:text-white/65 hover:text-[#0B1220] dark:hover:text-white"
            }`}
          >
            <ShieldAlert className="h-4 w-4" />
            <span>Overview</span>
            {vulns.length > 0 && (
              <span className="rounded-full bg-[#FF7A59] px-2 py-0.5 font-mono text-[10px] text-white leading-none">
                {vulns.length}
              </span>
            )}
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("blast")}
            className={`flex items-center justify-center gap-1.5 rounded-full py-2 text-xs sm:text-[13px] font-semibold transition ${
              activeTab === "blast"
                ? "bg-[#0B1220] text-white dark:bg-white dark:text-[#0B1220] shadow-sm"
                : "text-[#5B5B6B] dark:text-white/65 hover:text-[#0B1220] dark:hover:text-white"
            }`}
          >
            <GitBranch className="h-4 w-4" />
            <span>Blast</span>
            <span className="rounded-full bg-black/10 dark:bg-white/15 px-2 py-0.5 font-mono text-[10px] leading-none">
              {exposedCount}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab("typosquat")}
            className={`flex items-center justify-center gap-1.5 rounded-full py-2 text-xs sm:text-[13px] font-semibold transition ${
              activeTab === "typosquat"
                ? "bg-[#0B1220] text-white dark:bg-white dark:text-[#0B1220] shadow-sm"
                : "text-[#5B5B6B] dark:text-white/65 hover:text-[#0B1220] dark:hover:text-white"
            }`}
          >
            <Radar className="h-4 w-4" />
            <span>Radar</span>
            {typoCount > 0 && (
              <span
                className={`rounded-full px-2 py-0.5 font-mono text-[10px] leading-none ${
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
      <div className="flex-1 lg:min-h-0 lg:overflow-y-auto px-6 py-5 space-y-6">
        {loading && (
          <div className="rounded-2xl bg-[#EEF0FF] dark:bg-[#5B4BFF]/20 px-4 py-3 font-mono text-xs text-[#3B45FF] dark:text-[#B8BCFF]">
            Querying ArangoDB multi-model index...
          </div>
        )}

        {activeTab === "overview" && (
          <div className="space-y-6">
            {/* Rounded KPI Cards */}
            <div
              className={`grid gap-3.5 ${
                panelMode === "full" ? "grid-cols-2 sm:grid-cols-4" : "grid-cols-2"
              }`}
            >
              <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-[#0E1522]/70 p-4">
                <div className="font-mono text-[11px] uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                  30d Downloads
                </div>
                <div className="mt-1.5 text-2xl font-bold tracking-[-0.03em] text-[#0B1220] dark:text-white">
                  {formatDownloads(pkg.downloads_30d)}
                </div>
              </div>
              <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-[#0E1522]/70 p-4">
                <div className="font-mono text-[11px] uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                  Release Date
                </div>
                <div className="mt-2 truncate font-mono text-sm font-semibold text-[#0B1220] dark:text-white">
                  {pkg.release_timestamp
                    ? pkg.release_timestamp.slice(0, 10)
                    : "Unknown"}
                </div>
              </div>
              {panelMode === "full" && (
                <>
                  <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-[#0E1522]/70 p-4">
                    <div className="font-mono text-[11px] uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                      Direct Deps
                    </div>
                    <div className="mt-1.5 text-2xl font-bold tracking-[-0.03em] text-[#0B1220] dark:text-white">
                      {pkg.dependency_count ?? 0}
                    </div>
                  </div>
                  <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-[#0E1522]/70 p-4">
                    <div className="font-mono text-[11px] uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                      License
                    </div>
                    <div className="mt-2 truncate font-mono text-sm font-semibold text-[#0B1220] dark:text-white">
                      {pkg.license || "Unspecified"}
                    </div>
                  </div>
                </>
              )}
            </div>

            {/* Install-script status card */}
            <div
              className={`rounded-2xl border p-4 ${
                pkg.has_install_scripts
                  ? "border-[#FFB48A] bg-[#FFF1E8] text-[#B7561F] dark:border-[#FF7A59]/45 dark:bg-[#FF7A59]/15 dark:text-[#FFB48A]"
                  : "border-[#13864A]/20 bg-[#E7F8EE] text-[#13864A] dark:border-[#8CF0B4]/25 dark:bg-[#13864A]/15 dark:text-[#8CF0B4]"
              }`}
            >
              <div className="flex items-center gap-2 text-[13px] font-semibold">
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
                <p className="mt-2.5 rounded-xl bg-white/70 dark:bg-black/30 p-3 font-mono text-xs leading-relaxed break-words">
                  {pkg.install_script_details}
                </p>
              )}
            </div>

            {/* Maintainers */}
            <div>
              <h3 className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#6B6B78] dark:text-white/60">
                <UserCheck className="h-3.5 w-3.5" />
                Maintainers ({maintainers.length})
              </h3>
              <div className="mt-2.5 flex flex-wrap gap-2">
                {maintainers.length > 0 ? (
                  maintainers.map((m) => (
                    <span
                      key={m.key}
                      className="rounded-full border border-[#0B1220]/10 dark:border-white/15 bg-[#F8F8F6] dark:bg-white/[0.06] px-3.5 py-1.5 text-[13px] font-medium text-[#0B1220] dark:text-white/90"
                    >
                      {m.name}
                    </span>
                  ))
                ) : (
                  <span className="text-[13px] text-[#6B6B78] dark:text-white/55">
                    No maintainer records linked.
                  </span>
                )}
              </div>
            </div>

            {/* OSV Advisories */}
            <div>
              <h3 className="flex items-center gap-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-[#6B6B78] dark:text-white/60">
                <ShieldAlert className="h-3.5 w-3.5" />
                OSV.dev Advisories ({vulns.length})
              </h3>
              <div
                className={`mt-2.5 grid gap-3 ${
                  isExpanded ? "grid-cols-1 xl:grid-cols-2" : "grid-cols-1"
                }`}
              >
                {vulns.length === 0 ? (
                  <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-white/[0.03] p-4 text-[13px] text-[#6B6B78] dark:text-white/60">
                    No known OSV advisories for this version.
                  </div>
                ) : (
                  vulns.map((v) => (
                    <a
                      key={v.id}
                      href={v.url}
                      target="_blank"
                      rel="noreferrer"
                      className="block rounded-2xl border border-[#C92A42]/25 bg-[#FFF5F6] hover:bg-[#FFEBF0] dark:border-[#FF7A59]/35 dark:bg-[#2A171F] dark:hover:bg-[#341C26] p-4 transition"
                    >
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono text-[13px] font-semibold text-[#C92A42] dark:text-[#FF9AA7]">
                          {v.id}
                        </span>
                        <div className="flex items-center gap-1.5">
                          <span className="rounded-full bg-[#C92A42]/10 dark:bg-[#C92A42]/30 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-[#C92A42] dark:text-[#FF9AA7]">
                            {v.severity}
                          </span>
                          <ArrowUpRight className="h-4 w-4 text-[#6B6B78] dark:text-white/50" />
                        </div>
                      </div>
                      <p className="mt-2 text-[13px] leading-relaxed text-[#0B1220]/80 dark:text-white/80">
                        {v.summary}
                      </p>
                      {v.aliases && v.aliases.length > 0 && (
                        <div className="mt-2.5 flex flex-wrap gap-1.5">
                          {v.aliases.map((alias) => (
                            <span
                              key={alias}
                              className="rounded-full bg-white/85 dark:bg-white/10 px-2.5 py-0.5 font-mono text-[11px] text-[#5B5B6B] dark:text-white/75"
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
          </div>
        )}

        {activeTab === "blast" && (
          <div className="space-y-6">
            <div className="grid grid-cols-2 gap-3.5">
              <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-[#0E1522]/70 p-4">
                <div className="font-mono text-[11px] uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                  Exposed Packages
                </div>
                <div className="mt-1.5 text-3xl font-bold tracking-[-0.03em] text-[#5B4BFF] dark:text-[#9CA3FF]">
                  {blastRadius?.total_exposed_packages ?? 0}
                </div>
              </div>
              <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6] dark:bg-[#0E1522]/70 p-4">
                <div className="font-mono text-[11px] uppercase tracking-wider text-[#6B6B78] dark:text-white/55">
                  Exposed 30d Reach
                </div>
                <div className="mt-1.5 text-3xl font-bold tracking-[-0.03em] text-[#0B1220] dark:text-white">
                  {formatDownloads(blastRadius?.total_exposed_downloads_30d)}
                </div>
              </div>
            </div>

            {blastRadius && Object.keys(blastRadius.by_hop).length > 0 ? (
              <div className="space-y-5">
                {Object.entries(blastRadius.by_hop).map(([hop, deps]) => (
                  <div
                    key={hop}
                    className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 bg-[#F8F8F6]/70 dark:bg-[#0E1522]/50 p-4"
                  >
                    <div className="flex items-center justify-between border-b border-[#0B1220]/[0.08] dark:border-white/10 pb-2 font-mono text-xs font-semibold text-[#5B5B6B] dark:text-white/70">
                      <span>HOP {hop} DEPENDENTS</span>
                      <span>{deps.length} packages</span>
                    </div>
                    <div className="mt-3 flex flex-wrap gap-2">
                      {deps.map((dep) => (
                        <button
                          key={dep.id}
                          type="button"
                          onClick={() => onSelectPackage(dep.ecosystem, dep.name)}
                          className="inline-flex items-center gap-2 rounded-full border border-[#0B1220]/10 dark:border-white/15 bg-white dark:bg-white/[0.06] hover:border-[#5B4BFF] px-3.5 py-1.5 text-[13px] font-medium text-[#0B1220] dark:text-white transition"
                        >
                          <span>{dep.name}</span>
                          <span className="font-mono text-[11px] text-[#6B6B78] dark:text-white/60">
                            {formatDownloads(dep.downloads_30d)}
                          </span>
                        </button>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 p-5 text-[13px] text-[#6B6B78] dark:text-white/60">
                No downstream dependents found in the seeded graph within 5 hops.
              </div>
            )}
          </div>
        )}

        {activeTab === "typosquat" && (
          <div className="space-y-5">
            {typosquats?.typosquat_detected && (
              <div className="rounded-2xl border border-[#FFB48A] bg-[#FFF1E8] dark:border-[#FF7A59]/40 dark:bg-[#FF7A59]/15 p-4 text-[13px] text-[#B7561F] dark:text-[#FFB48A] flex items-start gap-3">
                <AlertOctagon className="h-5 w-5 shrink-0 mt-0.5" />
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

            <div
              className={`grid gap-3.5 ${
                isExpanded ? "grid-cols-1 xl:grid-cols-2" : "grid-cols-1"
              }`}
            >
              {typosquats && typosquats.matches.length > 0 ? (
                typosquats.matches.map((m) => {
                  const rel =
                    REL_LABELS[m.relationship] || REL_LABELS.lexical_neighbor;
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
                        <div className="flex items-center gap-2 min-w-0">
                          <span className="truncate font-semibold text-[15px] tracking-[-0.015em] text-[#0B1220] dark:text-white">
                            {m.name}
                          </span>
                          <span className="font-mono text-[11px] text-[#6B6B78] dark:text-white/55">
                            v{m.version}
                          </span>
                        </div>
                        <span
                          className={`shrink-0 rounded-full px-3 py-0.5 font-mono text-[11px] ${rel.classes}`}
                        >
                          {rel.text}
                        </span>
                      </div>

                      {m.summary && (
                        <p className="mt-2 line-clamp-2 text-xs leading-relaxed text-[#0B1220]/70 dark:text-white/65">
                          {m.summary}
                        </p>
                      )}

                      <div className="mt-3 grid grid-cols-3 gap-2 font-mono text-xs text-[#6B6B78] dark:text-white/65">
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
                <div className="rounded-2xl border border-[#0B1220]/[0.08] dark:border-white/10 p-5 text-[13px] text-[#6B6B78] dark:text-white/60">
                  No Levenshtein (distance ≤ 2) or high-similarity README clones
                  detected for {pkg.name}.
                </div>
              )}
            </div>
          </div>
        )}
      </div>
    </aside>
  );
}
