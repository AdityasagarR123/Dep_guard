export type Ecosystem = "pypi" | "npm";

export type RiskLevel = "clean" | "install_script" | "vulnerable" | "typosquat" | "unknown";

export interface OsvAdvisory {
  id: string;
  summary: string;
  severity: string;
  aliases: string[];
  url: string;
}

export interface MaintainerInfo {
  key: string;
  name: string;
  email?: string;
}

export interface PackageSummary {
  _id?: string;
  _key?: string;
  key?: string;
  ecosystem: Ecosystem;
  name: string;
  version: string;
  summary?: string;
  downloads_30d: number;
  vuln_count: number;
  osv_vulns?: OsvAdvisory[];
  has_install_scripts: boolean;
  install_script_details?: string;
  dependency_count: number;
  is_synthetic_typosquat?: boolean;
  release_timestamp?: string;
  homepage?: string;
  license?: string;
  risk_level: RiskLevel;
  maintainers?: MaintainerInfo[];
}

export interface GraphNodeData extends PackageSummary {
  id: string;
  key: string;
  hop: number;
  is_root: boolean;
  [key: string]: unknown;
}

export interface GraphNode {
  id: string;
  type: string;
  position: { x: number; y: number };
  data: GraphNodeData;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  label?: string;
  animated?: boolean;
  data?: {
    version_constraint: string;
    target_risk: RiskLevel;
  };
}

export interface PackageGraphResponse {
  root: PackageSummary;
  depth: number;
  nodes: GraphNode[];
  edges: GraphEdge[];
  maintainers: MaintainerInfo[];
}

export interface BlastRadiusDependent {
  id: string;
  key: string;
  ecosystem: Ecosystem;
  name: string;
  version: string;
  downloads_30d: number;
  vuln_count: number;
  has_install_scripts: boolean;
  is_synthetic_typosquat: boolean;
  hop: number;
  risk_level: RiskLevel;
}

export interface BlastRadiusResponse {
  target: PackageSummary;
  max_depth: number;
  total_exposed_packages: number;
  total_exposed_downloads_30d: number;
  by_hop: Record<string, BlastRadiusDependent[]>;
  dependents: BlastRadiusDependent[];
}

export interface TyposquatMatch {
  id: string;
  key: string;
  ecosystem: Ecosystem;
  name: string;
  version: string;
  summary: string;
  downloads_30d: number;
  vuln_count: number;
  has_install_scripts: boolean;
  is_synthetic_typosquat: boolean;
  edit_distance: number;
  cosine_similarity: number;
  combined_score: number;
  match_source: string;
  relationship: "impersonated_target" | "suspected_typosquat" | "readme_clone" | "lexical_neighbor";
  risk_level: RiskLevel;
}

export interface TyposquatsResponse {
  target: PackageSummary;
  matches: TyposquatMatch[];
  total_matches: number;
  typosquat_detected: boolean;
}

export interface HealthResponse {
  status: string;
  arangodb_version: string;
  database: string;
  counts: {
    packages: number;
    maintainers: number;
    depends_on: number;
    maintained_by: number;
  };
  indexes: {
    pkg_search_view: boolean;
    idx_readme_vec: boolean;
  };
}

export interface LockfileFinding {
  key?: string;
  name: string;
  version?: string;
  ecosystem: Ecosystem;
  requested_spec: string;
  status: "audited" | "not_found";
  risk_level: RiskLevel;
  vuln_count: number;
  osv_vulns?: OsvAdvisory[];
  has_install_scripts: boolean;
  install_script_details?: string;
  typosquat_alerts: TyposquatMatch[];
  transitive_count?: number;
  transitive_issues: Array<{
    key: string;
    name: string;
    version: string;
    ecosystem: Ecosystem;
    vuln_count: number;
    has_install_scripts: boolean;
    hop: number;
    risk_level: RiskLevel;
  }>;
}

export interface LockfileScanResponse {
  filename: string;
  ecosystem: Ecosystem;
  direct_count: number;
  newly_ingested_count: number;
  summary: {
    critical_vulns: number;
    install_script_pkgs: number;
    typosquat_suspects: number;
    transitive_risk_nodes: number;
  };
  findings: LockfileFinding[];
  transitive_risks: LockfileFinding["transitive_issues"];
}
