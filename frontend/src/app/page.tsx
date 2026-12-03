"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import {
  ArrowUpRight,
  Layers,
  Moon,
  Search,
  Sun,
} from "lucide-react";
import { DependencyGraph } from "@/components/DependencyGraph";
import { LockfileDropzone } from "@/components/LockfileDropzone";
import {
  PackageForensicsPanel,
  type PanelMode,
} from "@/components/PackageForensicsPanel";
import {
  getBlastRadius,
  getHealth,
  getPackageGraph,
  getTyposquats,
  searchPackages,
} from "@/lib/api";
import type {
  BlastRadiusResponse,
  HealthResponse,
  PackageGraphResponse,
  PackageSummary,
  TyposquatsResponse,
} from "@/types/depguard";

const QUICK_PIVOTS = [
  { ecosystem: "pypi", name: "requests", label: "pypi:requests" },
  { ecosystem: "pypi", name: "reqeusts", label: "pypi:reqeusts · typosquat" },
  { ecosystem: "pypi", name: "urllib3", label: "pypi:urllib3" },
  { ecosystem: "npm", name: "loadsh", label: "npm:loadsh · typosquat" },
  { ecosystem: "npm", name: "express", label: "npm:express" },
];

export default function HomePage() {
  const [isDark, setIsDark] = useState(false);
  const [health, setHealth] = useState<HealthResponse | null>(null);

  const [target, setTarget] = useState<{ ecosystem: string; name: string }>({
    ecosystem: "pypi",
    name: "requests",
  });
  const [depth, setDepth] = useState<number>(2);
  const [ecoFilter, setEcoFilter] = useState<"all" | "pypi" | "npm">("all");

  const [searchQuery, setSearchQuery] = useState("");
  const [searchResults, setSearchResults] = useState<PackageSummary[]>([]);
  const [searchOpen, setSearchOpen] = useState(false);
  const searchBoxRef = useRef<HTMLDivElement | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const [graphData, setGraphData] = useState<PackageGraphResponse | null>(null);
  const [blastData, setBlastData] = useState<BlastRadiusResponse | null>(null);
  const [typoData, setTypoData] = useState<TyposquatsResponse | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scannerOpen, setScannerOpen] = useState(false);
  const [panelMode, setPanelMode] = useState<PanelMode>("split");

  // Sync dark class on <html>
  useEffect(() => {
    const root = document.documentElement;
    if (isDark) {
      root.classList.add("dark");
    } else {
      root.classList.remove("dark");
    }
  }, [isDark]);

  // ⌘K / Ctrl+K shortcut to focus search
  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        searchInputRef.current?.focus();
        setSearchOpen(true);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, []);

  // Fetch health stats on mount
  useEffect(() => {
    getHealth()
      .then(setHealth)
      .catch(() => {
        /* surfaced via graph error banner if backend is unreachable */
      });
  }, []);

  const loadPackageForensics = useCallback(
    async (ecosystem: string, name: string, graphDepth: number) => {
      setLoading(true);
      setError(null);
      try {
        const [g, b, t] = await Promise.all([
          getPackageGraph(ecosystem, name, graphDepth),
          getBlastRadius(ecosystem, name, 5),
          getTyposquats(ecosystem, name),
        ]);
        setGraphData(g);
        setBlastData(b);
        setTypoData(t);
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : "Failed to load package forensics from FastAPI backend."
        );
      } finally {
        setLoading(false);
      }
    },
    []
  );

  useEffect(() => {
    void loadPackageForensics(target.ecosystem, target.name, depth);
  }, [target.ecosystem, target.name, depth, loadPackageForensics]);

  useEffect(() => {
    const timer = setTimeout(() => {
      searchPackages(searchQuery, ecoFilter, 12)
        .then((res) => setSearchResults(res.results))
        .catch(() => setSearchResults([]));
    }, 180);
    return () => clearTimeout(timer);
  }, [searchQuery, ecoFilter]);

  useEffect(() => {
    function handleOutside(e: MouseEvent) {
      if (
        searchBoxRef.current &&
        !searchBoxRef.current.contains(e.target as Node)
      ) {
        setSearchOpen(false);
      }
    }
    document.addEventListener("mousedown", handleOutside);
    return () => document.removeEventListener("mousedown", handleOutside);
  }, []);

  const handleSelectPackage = useCallback((ecosystem: string, name: string) => {
    setTarget({ ecosystem, name });
    setSearchOpen(false);
  }, []);

  const activePkg: PackageSummary | null =
    typoData?.target || graphData?.root
      ? {
          ...(graphData?.root || typoData!.target),
          maintainers:
            graphData?.maintainers || graphData?.root?.maintainers || [],
          risk_level:
            typoData?.target?.risk_level ||
            graphData?.root?.risk_level ||
            "clean",
        }
      : null;

  return (
    <div className="flex min-h-screen lg:h-screen flex-col lg:overflow-hidden bg-[#F6F6F3] dark:bg-[#0E1522] text-[#0B1220] dark:text-white">
      {/* Tidewell Floating Editorial Header */}
      <header className="z-30 flex flex-wrap items-center justify-between gap-3 border-b border-[#0B1220]/[0.08] dark:border-white/10 bg-white/85 dark:bg-[#141D2E]/85 px-5 py-3 backdrop-blur-xl">
        {/* Brand Mark */}
        <div className="flex items-center gap-3">
          <div className="tidewell-orb h-8 w-8 shrink-0 rounded-full" />
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-base font-bold tracking-[-0.025em]">
                DepGuard
              </h1>
              <span className="rounded-full bg-[#0B1220] dark:bg-white px-2 py-0.5 font-mono text-[10px] font-semibold text-white dark:text-[#0B1220]">
                NEW
              </span>
            </div>
            <p className="text-[11px] text-[#6B6B78] dark:text-white/60">
              Multi-Model Supply-Chain Forensics
            </p>
          </div>
        </div>

        {/* Pill Search & Filters */}
        <div className="flex flex-1 flex-wrap items-center justify-center gap-2 max-w-2xl">
          <div ref={searchBoxRef} className="relative flex-1 min-w-[220px]">
            <Search className="pointer-events-none absolute left-3.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-[#6B6B78] dark:text-white/50" />
            <input
              ref={searchInputRef}
              type="text"
              value={searchQuery}
              onFocus={() => setSearchOpen(true)}
              onChange={(e) => {
                setSearchQuery(e.target.value);
                setSearchOpen(true);
              }}
              placeholder="Search packages (requests, reqeusts, urllib3, loadsh)..."
              className="w-full rounded-full border border-[#0B1220]/12 dark:border-white/15 bg-[#F6F6F3] dark:bg-[#0E1522] py-2 pl-9 pr-12 text-xs text-[#0B1220] dark:text-white placeholder:text-[#8A8A96] focus:border-[#5B4BFF] focus:outline-none"
            />
            <kbd className="pointer-events-none absolute right-3 top-1/2 -translate-y-1/2 rounded-full bg-white dark:bg-white/10 border border-[#0B1220]/10 dark:border-white/15 px-2 py-0.5 font-mono text-[10px] text-[#6B6B78] dark:text-white/60">
              ⌘K
            </kbd>

            {searchOpen && searchResults.length > 0 && (
              <div className="absolute left-0 right-0 top-full z-50 mt-2 max-h-72 overflow-y-auto rounded-2xl border border-[#0B1220]/10 dark:border-white/15 bg-white dark:bg-[#141D2E] p-1.5 shadow-2xl">
                {searchResults.map((item) => (
                  <button
                    key={`${item.ecosystem}:${item.name}`}
                    type="button"
                    onClick={() => handleSelectPackage(item.ecosystem, item.name)}
                    className="flex w-full items-center justify-between gap-2 rounded-xl px-3 py-2 text-left text-xs hover:bg-[#F6F6F3] dark:hover:bg-white/10 transition"
                  >
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="rounded-full bg-[#EEF0FF] dark:bg-[#5B4BFF]/25 px-2 py-0.5 font-mono text-[10px] font-semibold uppercase text-[#3B45FF] dark:text-[#B8BCFF]">
                        {item.ecosystem}
                      </span>
                      <span className="truncate font-semibold">{item.name}</span>
                      <span className="font-mono text-[10px] text-[#6B6B78] dark:text-white/55">
                        v{item.version}
                      </span>
                    </div>
                    <div className="flex items-center gap-1.5 shrink-0">
                      {item.is_synthetic_typosquat && (
                        <span className="rounded-full tidewell-gradient px-2 py-0.5 font-mono text-[10px] font-semibold text-white">
                          Typosquat
                        </span>
                      )}
                      {item.vuln_count > 0 && (
                        <span className="rounded-full bg-[#FFE9EC] dark:bg-[#C92A42]/25 px-2 py-0.5 font-mono text-[10px] text-[#C92A42] dark:text-[#FF9AA7]">
                          {item.vuln_count} OSV
                        </span>
                      )}
                      {item.has_install_scripts && !item.is_synthetic_typosquat && (
                        <span className="rounded-full bg-[#FFF1E8] dark:bg-[#FF7A59]/20 px-2 py-0.5 font-mono text-[10px] text-[#B7561F] dark:text-[#FFB48A]">
                          Hook
                        </span>
                      )}
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>

          {/* Ecosystem Pill Filter */}
          <div className="flex items-center rounded-full border border-[#0B1220]/10 dark:border-white/15 bg-[#F6F6F3] dark:bg-[#0E1522] p-0.5 text-xs">
            {(["all", "pypi", "npm"] as const).map((eco) => (
              <button
                key={eco}
                type="button"
                onClick={() => setEcoFilter(eco)}
                className={`rounded-full px-3 py-1 font-medium capitalize transition ${
                  ecoFilter === eco
                    ? "bg-[#0B1220] text-white dark:bg-white dark:text-[#0B1220] shadow-sm"
                    : "text-[#5B5B6B] dark:text-white/65 hover:text-[#0B1220] dark:hover:text-white"
                }`}
              >
                {eco}
              </button>
            ))}
          </div>

          {/* Depth Pill Selector */}
          <div className="flex items-center gap-1 rounded-full border border-[#0B1220]/10 dark:border-white/15 bg-[#F6F6F3] dark:bg-[#0E1522] px-2.5 py-1 text-xs">
            <Layers className="h-3.5 w-3.5 text-[#6B6B78] dark:text-white/55" />
            <span className="text-[#6B6B78] dark:text-white/55 font-medium">
              Depth
            </span>
            {[1, 2, 3].map((d) => (
              <button
                key={d}
                type="button"
                onClick={() => setDepth(d)}
                className={`rounded-full px-2 py-0.5 font-mono font-semibold transition ${
                  depth === d
                    ? "bg-[#0B1220] text-white dark:bg-white dark:text-[#0B1220]"
                    : "text-[#5B5B6B] dark:text-white/65 hover:bg-black/5 dark:hover:bg-white/10"
                }`}
              >
                {d}
              </button>
            ))}
          </div>
        </div>

        {/* Actions & Status */}
        <div className="flex items-center gap-2.5">
          {health && (
            <div className="hidden xl:flex items-center gap-2 rounded-full bg-[#E7F8EE] dark:bg-[#13864A]/20 px-3 py-1.5 font-mono text-[11px] font-medium text-[#13864A] dark:text-[#8CF0B4]">
              <span className="h-2 w-2 rounded-full bg-[#13864A] dark:bg-[#8CF0B4]" />
              <span>
                {health.counts.packages} pkgs · {health.counts.depends_on} edges
              </span>
            </div>
          )}

          <button
            type="button"
            aria-label="Toggle theme"
            onClick={() => setIsDark((prev) => !prev)}
            className="rounded-full border border-[#0B1220]/12 dark:border-white/15 bg-[#F6F6F3] dark:bg-[#0E1522] p-2 text-[#0B1220] dark:text-white hover:border-[#5B4BFF] transition"
          >
            {isDark ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
          </button>

          <button
            type="button"
            onClick={() => setScannerOpen(true)}
            className="flex items-center gap-1.5 rounded-full bg-[#0B1220] dark:bg-white px-4 py-2 text-xs font-semibold text-white dark:text-[#0B1220] shadow-sm hover:opacity-90 transition"
          >
            <span>Scan Lockfile</span>
            <ArrowUpRight className="h-3.5 w-3.5" />
          </button>
        </div>
      </header>

      {/* Quick Target Strip */}
      <div className="flex items-center gap-2 overflow-x-auto border-b border-[#0B1220]/[0.07] dark:border-white/10 bg-[#F8F8F6] dark:bg-[#141D2E]/60 px-5 py-2 text-[11px]">
        <span className="shrink-0 font-mono uppercase tracking-wider text-[#6B6B78] dark:text-white/55 flex items-center gap-1.5">
          <span className="h-1.5 w-1.5 rounded-full bg-[#FF7A59]" />
          Quick Targets:
        </span>
        {QUICK_PIVOTS.map((q) => {
          const active =
            target.ecosystem === q.ecosystem && target.name === q.name;
          return (
            <button
              key={q.label}
              type="button"
              onClick={() => handleSelectPackage(q.ecosystem, q.name)}
              className={`shrink-0 rounded-full px-3 py-1 font-mono transition ${
                active
                  ? "bg-[#0B1220] text-white dark:bg-white dark:text-[#0B1220] font-semibold shadow-sm"
                  : "border border-[#0B1220]/10 dark:border-white/15 bg-white dark:bg-white/5 text-[#5B5B6B] dark:text-white/75 hover:border-[#5B4BFF]"
              }`}
            >
              {q.label}
            </button>
          );
        })}
      </div>

      {/* Main Split View */}
      <main
        className={`grid flex-1 min-h-0 grid-cols-1 ${
          panelMode === "full"
            ? "lg:grid-cols-1"
            : panelMode === "wide"
            ? "lg:grid-cols-[1fr_640px] xl:grid-cols-[42%_58%]"
            : "lg:grid-cols-[1fr_480px] xl:grid-cols-[1fr_520px]"
        }`}
      >
        {panelMode !== "full" && (
          <section className="relative h-[430px] lg:h-full lg:min-h-0">
            {error && (
              <div className="absolute left-5 right-5 top-4 z-20 rounded-2xl border border-[#C92A42]/30 bg-[#FFE9EC]/95 dark:bg-[#2A171F]/95 px-4 py-2.5 text-xs text-[#C92A42] dark:text-[#FF9AA7] backdrop-blur-md">
                {error}
              </div>
            )}
            <DependencyGraph
              nodes={graphData?.nodes || []}
              edges={graphData?.edges || []}
              selectedId={
                activePkg
                  ? `packages/${activePkg._key || activePkg.key}`
                  : undefined
              }
              isDark={isDark}
              onSelectPackage={handleSelectPackage}
            />
          </section>
        )}

        <section className="min-h-0 lg:h-full lg:overflow-hidden">
          <PackageForensicsPanel
            pkg={activePkg}
            blastRadius={blastData}
            typosquats={typoData}
            loading={loading}
            panelMode={panelMode}
            onChangePanelMode={setPanelMode}
            onSelectPackage={handleSelectPackage}
          />
        </section>
      </main>

      <LockfileDropzone
        open={scannerOpen}
        onClose={() => setScannerOpen(false)}
        onInspectPackage={handleSelectPackage}
      />
    </div>
  );
}
