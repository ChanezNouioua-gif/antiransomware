/**
 * Types du front, alignés champ par champ sur les schémas Pydantic du backend
 * (backend/app/schemas/*.py et backend/app/agents/state.py).
 * Les dates sont des chaînes ISO 8601, les énumérations reprennent les valeurs du backend.
 */

export type Severity = "low" | "medium" | "high" | "critical";
export type Verdict = "ransomware" | "suspicious" | "benign" | "unknown";
export type IncidentStatus =
  | "new"
  | "triage"
  | "investigating"
  | "awaiting_approval"
  | "responding"
  | "needs_manual_intervention"
  | "reporting"
  | "resolved"
  | "false_positive"
  | "failed";
export type ActionType =
  | "suspend_process"
  | "resume_process"
  | "kill_process"
  | "quarantine_binary"
  | "isolate_host"
  | "restore_from_snapshot"
  | "no_action";

export interface ProcessInfo {
  pid: number;
  name: string | null;
  exe: string | null;
  cmdline: string[];
  username: string | null;
  parent_pid: number | null;
}

export interface FileEventRecord {
  timestamp: string;
  event_type: string; // created | modified | moved | deleted
  path: string;
  dest_path: string | null;
  entropy: number | null;
}

export interface DetectionSignals {
  files_modified: number;
  files_renamed: number;
  files_deleted: number;
  distinct_extensions: number;
  new_extensions: string[];
  mean_entropy: number | null;
  entropy_delta: number | null;
  write_rate_per_sec: number;
  canary_triggered: boolean;
  baseline_mismatches: number;
  clamav_detections: string[];
  extension_mismatch_count: number;
}

export interface Alert {
  id: string;
  created_at: string;
  window_start: string;
  window_end: string;
  watched_path: string;
  process: ProcessInfo | null;
  signals: DetectionSignals;
  severity_hint: Severity;
  triggered_rules: string[];
  sample_events: FileEventRecord[];
  reflex_action: ActionType | null;
}

export interface TriageResult {
  verdict: Verdict;
  confidence: number;
  severity: Severity;
  reasoning: string;
  needs_investigation: boolean;
}

export interface Finding {
  tool: string;
  summary: string;
  evidence: Record<string, unknown>;
}

export interface InvestigationResult {
  verdict: Verdict;
  confidence: number;
  findings: Finding[];
  mitre_techniques: string[];
  summary: string;
}

export interface ProposedAction {
  action: ActionType;
  target: string | null;
  rationale: string;
  destructive: boolean;
  requires_approval: boolean;
}

export interface ApprovalDecision {
  approved: boolean;
  reviewer: string;
  comment: string | null;
  decided_at: string;
}

export interface ActionResult {
  action: ActionType;
  target: string | null;
  success: boolean;
  dry_run: boolean;
  detail: string;
  executed_at: string;
}

export interface TimelineEntry {
  timestamp: string;
  description: string;
}

export interface IncidentReport {
  incident_id: string;
  generated_at: string;
  title: string;
  severity: Severity;
  verdict: Verdict;
  summary: string;
  timeline: TimelineEntry[];
  affected_files_count: number;
  actions_taken: ActionResult[];
  mitre_techniques: string[];
  recommendations: string[];
}

export interface AuditEntry {
  timestamp: string;
  actor: string; // monitor | triage | investigator | responder | reporter | human:<nom>
  event: string;
  detail: Record<string, unknown>;
}

/** GET /incidents : une ligne par incident (schemas/incident.py::IncidentSummary). */
export interface IncidentSummary {
  incident_id: string;
  created_at: string;
  status: IncidentStatus;
  severity: Severity | null;
  verdict: Verdict | null;
  process_name: string | null;
  watched_path: string;
}

/** GET /incidents/{id} : l'IncidentState complet du graphe, sérialisé. */
export interface IncidentDetail extends IncidentSummary {
  alert: Alert;
  triage: TriageResult | null;
  investigation: InvestigationResult | null;
  proposed_actions: ProposedAction[];
  approval: ApprovalDecision | null;
  action_results: ActionResult[];
  report: IncidentReport | null;
  audit_log: AuditEntry[];
  error: string | null;
}

/** POST /incidents/{id}/approve */
export interface ApprovalRequest {
  approved: boolean;
  reviewer: string;
  comment?: string | null;
}

/** GET /health */
export interface Health {
  status: "ok" | "error";
  data: {
    uptime_seconds: number;
    agent: "anti-ransomware";
  } | null;
  error: string | null;
  watcher?: boolean;
  mock?: boolean;
  dry_run?: boolean;
}
