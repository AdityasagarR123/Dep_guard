"use client";

import React, { useEffect, useMemo } from "react";
import {
  Background,
  BackgroundVariant,
  Controls,
  Edge,
  Handle,
  MarkerType,
  MiniMap,
  Node,
  NodeProps,
  Position,
  ReactFlow,
  useEdgesState,
  useNodesState,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  AlertOctagon,
  CheckCircle2,
  FileWarning,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import type {
  GraphEdge,
  GraphNode,
  GraphNodeData,
  RiskLevel,
} from "@/types/depguard";

interface DependencyGraphProps {
  nodes: GraphNode[];
  edges: GraphEdge[];
  selectedId?: string;
  isDark: boolean;
  onSelectPackage: (ecosystem: string, name: string) => void;
}

const RISK_STYLES: Record<
  RiskLevel,
  {
    border: string;
    bg: string;
    badge: string;
    label: string;
    minimap: string;
  }
> = {
  clean: {
    border: "border-[#0B1220]/10 dark:border-white/15",
    bg: "bg-white dark:bg-[#141D2E]/95",
    badge:
      "bg-[#E7F8EE] text-[#13864A] dark:bg-[#13864A]/20 dark:text-[#8CF0B4]",
    label: "Clean",
    minimap: "#13864A",
  },
  install_script: {
    border: "border-[#FFB48A] dark:border-[#FF7A59]/60",
    bg: "bg-[#FFFBF8] dark:bg-[#231919]/95",
    badge:
      "bg-[#FFF1E8] text-[#B7561F] dark:bg-[#FF7A59]/20 dark:text-[#FFB48A]",
    label: "Install Hook",
    minimap: "#FF7A59",
  },
  vulnerable: {
    border: "border-[#FF7A59]/70 dark:border-[#FF7A59]/70",
    bg: "bg-[#FFF6F6] dark:bg-[#25161E]/95",
    badge:
      "bg-[#FFE9EC] text-[#C92A42] dark:bg-[#C92A42]/25 dark:text-[#FF9AA7]",
    label: "OSV Advisory",
    minimap: "#C92A42",
  },
  typosquat: {
    border: "border-[#5B4BFF]/60 dark:border-[#5B4BFF]/70",
    bg: "bg-gradient-to-br from-[#FFFFFF] via-[#F7F6FF] to-[#FFF4EE] dark:from-[#171932] dark:to-[#221922]",
    badge: "tidewell-gradient text-white font-semibold",
    label: "Typosquat",
    minimap: "#5B4BFF",
  },
  unknown: {
    border: "border-[#0B1220]/10 dark:border-white/10",
    bg: "bg-[#F8F8F6] dark:bg-[#141D2E]",
    badge: "bg-[#EAEAEE] text-[#5B5B6B] dark:bg-white/10 dark:text-white/70",
    label: "Unknown",
    minimap: "#8A8A96",
  },
};

function RiskIcon({ risk }: { risk: RiskLevel }) {
  switch (risk) {
    case "typosquat":
      return <AlertOctagon className="h-4 w-4 text-[#5B4BFF]" />;
    case "vulnerable":
      return <ShieldAlert className="h-4 w-4 text-[#C92A42]" />;
    case "install_script":
      return <Terminal className="h-4 w-4 text-[#FF7A59]" />;
    case "clean":
      return <CheckCircle2 className="h-4 w-4 text-[#13864A] dark:text-[#8CF0B4]" />;
    default:
      return <FileWarning className="h-4 w-4 text-[#8A8A96]" />;
  }
}

function PackageNode({ data, selected }: NodeProps<Node<GraphNodeData>>) {
  const style = RISK_STYLES[data.risk_level || "clean"];
  const isRoot = Boolean(data.is_root);

  return (
    <div
      className={`group relative w-[244px] rounded-2xl border px-4 py-3.5 tidewell-card transition-all duration-200 cursor-pointer ${
        style.border
      } ${style.bg} ${
        selected || isRoot
          ? "ring-2 ring-[#5B4BFF]/75 dark:ring-[#8cc6ff]/75 scale-[1.02]"
          : "hover:-translate-y-0.5 hover:border-[#0B1220]/25 dark:hover:border-white/30"
      }`}
    >
      <Handle
        type="target"
        position={Position.Top}
        className="!h-2.5 !w-2.5 !rounded-full !border-2 !border-white dark:!border-[#0E1522] !bg-[#5B4BFF]"
      />

      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <span className="rounded-full bg-[#F6F6F3] dark:bg-white/10 px-2 py-0.5 font-mono text-[10px] font-medium uppercase tracking-wider text-[#5B5B6B] dark:text-white/75">
              {data.ecosystem}
            </span>
            {isRoot && (
              <span className="rounded-full bg-[#0B1220] dark:bg-white px-2 py-0.5 font-mono text-[10px] font-semibold uppercase tracking-wider text-white dark:text-[#0B1220]">
                Root
              </span>
            )}
          </div>
          <div className="mt-1.5 truncate text-[15px] font-semibold tracking-[-0.02em] text-[#0B1220] dark:text-white">
            {data.name}
          </div>
        </div>
        <div className="mt-0.5 shrink-0">
          <RiskIcon risk={data.risk_level} />
        </div>
      </div>

      <div className="mt-3 flex items-center justify-between gap-2 border-t border-[#0B1220]/[0.07] dark:border-white/10 pt-2.5 text-[11px]">
        <span className="font-mono text-[#6B6B78] dark:text-white/60 truncate">
          v{data.version || "0.0.0"}
        </span>
        <span className={`rounded-full px-2.5 py-0.5 font-mono text-[10px] font-medium ${style.badge}`}>
          {data.vuln_count > 0
            ? `${data.vuln_count} CVE/OSV`
            : style.label}
        </span>
      </div>

      <Handle
        type="source"
        position={Position.Bottom}
        className="!h-2.5 !w-2.5 !rounded-full !border-2 !border-white dark:!border-[#0E1522] !bg-[#FF7A59]"
      />
    </div>
  );
}

const nodeTypes = { packageNode: PackageNode };

export function DependencyGraph({
  nodes: rawNodes,
  edges: rawEdges,
  selectedId,
  isDark,
  onSelectPackage,
}: DependencyGraphProps) {
  const mappedNodes: Node<GraphNodeData>[] = useMemo(
    () =>
      rawNodes.map((n) => ({
        id: n.id,
        type: "packageNode",
        position: n.position,
        selected: n.id === selectedId,
        data: n.data,
      })),
    [rawNodes, selectedId]
  );

  const mappedEdges: Edge[] = useMemo(
    () =>
      rawEdges.map((e) => {
        const isDanger =
          e.data?.target_risk === "vulnerable" ||
          e.data?.target_risk === "typosquat";
        const edgeColor = isDanger
          ? "#FF7A59"
          : isDark
          ? "#8A94FF"
          : "#5B4BFF";
        return {
          id: e.id,
          source: e.source,
          target: e.target,
          type: "smoothstep",
          label: e.label || "*",
          animated: Boolean(e.animated),
          markerEnd: {
            type: MarkerType.ArrowClosed,
            width: 15,
            height: 15,
            color: edgeColor,
          },
          style: {
            stroke: edgeColor,
            strokeWidth: isDanger ? 2 : 1.5,
            opacity: isDanger ? 0.9 : 0.55,
          },
          labelStyle: {
            fill: isDark ? "#EAEAEE" : "#0B1220",
            fontSize: 10,
            fontFamily: "var(--font-plex-mono), monospace",
            fontWeight: 500,
          },
          labelBgStyle: {
            fill: isDark ? "#141D2E" : "#FFFFFF",
            fillOpacity: 0.92,
          },
          labelBgPadding: [6, 3],
          labelBgBorderRadius: 999,
        };
      }),
    [rawEdges, isDark]
  );

  const [nodes, setNodes, onNodesChange] = useNodesState(mappedNodes);
  const [edges, setEdges, onEdgesChange] = useEdgesState(mappedEdges);

  useEffect(() => {
    setNodes(mappedNodes);
  }, [mappedNodes, setNodes]);

  useEffect(() => {
    setEdges(mappedEdges);
  }, [mappedEdges, setEdges]);

  return (
    <div className="relative h-full w-full overflow-hidden tidewell-stage">
      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        onNodesChange={onNodesChange}
        onEdgesChange={onEdgesChange}
        onNodeClick={(_, node) => {
          const d = node.data as GraphNodeData;
          onSelectPackage(d.ecosystem, d.name);
        }}
        fitView
        fitViewOptions={{ padding: 0.28 }}
        minZoom={0.25}
        maxZoom={1.75}
        proOptions={{ hideAttribution: true }}
      >
        <Background
          variant={BackgroundVariant.Dots}
          gap={22}
          size={1.1}
          color={isDark ? "rgba(255,255,255,0.12)" : "rgba(11,18,32,0.12)"}
        />
        <Controls />
        <MiniMap
          pannable
          zoomable
          className="!rounded-2xl !border !border-[#0B1220]/10 dark:!border-white/15 !bg-white/90 dark:!bg-[#141D2E]/90 !backdrop-blur-md"
          nodeColor={(n) => {
            const r = ((n.data as GraphNodeData)?.risk_level || "clean") as RiskLevel;
            return RISK_STYLES[r]?.minimap || "#13864A";
          }}
        />
      </ReactFlow>

      {/* Tidewell Pill Legend */}
      <div className="pointer-events-none absolute bottom-4 left-16 z-10 flex flex-wrap items-center gap-3 rounded-full border border-[#0B1220]/10 dark:border-white/15 bg-white/90 dark:bg-[#141D2E]/90 px-4 py-1.5 text-[11px] font-medium backdrop-blur-md tidewell-card">
        <span className="flex items-center gap-1.5 text-[#0B1220]/80 dark:text-white/80">
          <span className="h-2.5 w-2.5 rounded-full bg-[#13864A]" /> Clean
        </span>
        <span className="flex items-center gap-1.5 text-[#0B1220]/80 dark:text-white/80">
          <span className="h-2.5 w-2.5 rounded-full bg-[#FF7A59]" /> Install Hook
        </span>
        <span className="flex items-center gap-1.5 text-[#0B1220]/80 dark:text-white/80">
          <span className="h-2.5 w-2.5 rounded-full bg-[#C92A42]" /> OSV Advisory
        </span>
        <span className="flex items-center gap-1.5 text-[#0B1220]/80 dark:text-white/80">
          <span className="h-2.5 w-2.5 rounded-full tidewell-gradient" /> Typosquat
        </span>
      </div>
    </div>
  );
}
