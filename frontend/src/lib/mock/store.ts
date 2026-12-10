/**
 * Fausse API en mémoire (démonstration). Remplacée par FastAPI via API_BASE_URL.
 * Les données imitent ce que produira le backend : une Alert du monitor, puis les sorties
 * du triage, de l'investigation, de la validation humaine et du rapport.
 */
import { ACTION_LABEL, EVENT_LABEL } from "../format";
import type {
  ActionResult,
  ActionType,
  ApprovalRequest,
  Alert,
  AuditEntry,
  DetectionSignals,
  FileEventRecord,
  Health,
  IncidentDetail,
  IncidentReport,
  IncidentStatus,
  IncidentSummary,
  InvestigationResult,
  ProcessInfo,
  ProposedAction,
  Severity,
  TriageResult,
  Verdict,
} from "../types";

const DRY_RUN = true;
const MIN = 60_000;
const SEC = 1_000;

type Listener = (s: IncidentSummary) => void;
interface Store {
  incidents: Map<string, IncidentDetail>;
  listeners: Set<Listener>;
  progressing: Set<string>;
  ticker: ReturnType<typeof setInterval> | null;
  spawned: number;
  lastSpawn: number;
}

const g = globalThis as unknown as { __antiransomStore?: Store };

// ------------------------------------------------------------------ utilitaires
function rng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 4294967296;
  };
}
const iso = (t: number) => new Date(t).toISOString();
const hex32 = (r: () => number) => Array.from({ length: 32 }, () => Math.floor(r() * 16).toString(16)).join("");
const pick = <T,>(r: () => number, xs: T[]): T => xs[Math.floor(r() * xs.length)];
const audit = (t: number, actor: string, event: string, detail: Record<string, unknown> = {}): AuditEntry => ({
  timestamp: iso(t),
  actor,
  event,
  detail,
});

const DIRS = ["compta", "rh", "contrats", "clients", "direction"];
const NAMES = ["facture", "bulletin", "contrat", "devis", "bilan", "commande", "rapport"];
const EXTS = [".xlsx", ".docx", ".pdf", ".csv"];

function filePath(r: () => number, root: string, i: number): string {
  return `${root}/${pick(r, DIRS)}/${pick(r, NAMES)}_${1000 + i}${pick(r, EXTS)}`;
}

/** Chiffrement : quelques fichiers encore lisibles, puis une rafale à entropie ~7,9. */
function encryptionEvents(r: () => number, start: number, windowMs: number, count: number, root: string, calm = 4): FileEventRecord[] {
  return Array.from({ length: count }, (_, i) => {
    const path = filePath(r, root, i);
    const timestamp = iso(start + (windowMs * i) / count);
    return i < calm
      ? { timestamp, event_type: "modified", path, dest_path: null, entropy: 3.2 + r() * 1.8 }
      : { timestamp, event_type: "moved", path, dest_path: path + ".locked", entropy: 7.82 + r() * 0.17 };
  });
}

/** Script : entropie élevée mais irrégulière (certains fichiers à peine touchés). */
function scriptEvents(r: () => number, start: number, windowMs: number, count: number, root: string): FileEventRecord[] {
  return Array.from({ length: count }, (_, i) => {
    const path = filePath(r, root, i);
    return {
      timestamp: iso(start + (windowMs * i) / count),
      event_type: "modified",
      path,
      dest_path: null,
      entropy: r() < 0.28 ? 4.5 + r() * 1.6 : 7.45 + r() * 0.5,
    };
  });
}

/** Archivage légitime : une archive très entropique au milieu de fichiers lisibles. */
function archiveEvents(r: () => number, start: number, windowMs: number, count: number, root: string): FileEventRecord[] {
  return Array.from({ length: count }, (_, i) => {
    const timestamp = iso(start + (windowMs * i) / count);
    return i === count - 1
      ? { timestamp, event_type: "created", path: `${root}/sauvegarde_hebdo.zip`, dest_path: null, entropy: 7.99 }
      : { timestamp, event_type: "modified", path: filePath(r, root, i), dest_path: null, entropy: 3.8 + r() * 1.9 };
  });
}

function signals(partial: Partial<DetectionSignals>): DetectionSignals {
  return {
    files_modified: 0,
    files_renamed: 0,
    files_deleted: 0,
    distinct_extensions: 0,
    new_extensions: [],
    mean_entropy: null,
    entropy_delta: null,
    write_rate_per_sec: 0,
    canary_triggered: false,
    baseline_mismatches: 0,
    clamav_detections: [],
    extension_mismatch_count: 0,
    ...partial,
  };
}

function summaryOf(d: IncidentDetail): IncidentSummary {
  return {
    incident_id: d.incident_id,
    created_at: d.created_at,
    status: d.status,
    severity: d.triage?.severity ?? d.alert.severity_hint,
    verdict: d.investigation?.verdict ?? d.triage?.verdict ?? null,
    process_name: d.alert.process?.name ?? null,
    watched_path: d.watched_path,
  };
}

function base(id: string, createdAt: number, status: IncidentStatus, alert: Alert, audit_log: AuditEntry[]): IncidentDetail {
  return {
    incident_id: id,
    created_at: iso(createdAt),
    status,
    severity: alert.severity_hint,
    verdict: null,
    process_name: alert.process?.name ?? null,
    watched_path: alert.watched_path,
    alert,
    triage: null,
    investigation: null,
    proposed_actions: [],
    approval: null,
    action_results: [],
    report: null,
    audit_log,
    error: null,
  };
}

// ------------------------------------------------------------------ rapport
function buildReport(d: IncidentDetail): IncidentReport {
  const verdict: Verdict = d.investigation?.verdict ?? d.triage?.verdict ?? "unknown";
  const name = d.alert.process?.name ?? "processus non identifié";
  const recommendations =
    verdict === "ransomware"
      ? [
          "Restaurer les fichiers touchés depuis la dernière sauvegarde saine, après vérification de son intégrité.",
          "Révoquer les accès et changer les mots de passe du compte utilisé par le processus.",
          "Analyser le point d'entrée : document ou programme ouvert juste avant le début des écritures.",
          "Vérifier l'absence de la même activité sur les autres postes du partage.",
        ]
      : verdict === "suspicious"
        ? [
            "Contacter l'utilisateur à l'origine du processus pour confirmer l'intention.",
            "Conserver le script et son journal pour analyse.",
            "Si l'activité est légitime, l'ajouter à la liste d'exceptions du monitor.",
          ]
        : ["Ajouter ce processus à la liste d'exceptions du monitor pour éviter la répétition."];
  return {
    incident_id: d.incident_id,
    generated_at: iso(Date.now()),
    title: `Incident ${d.incident_id.slice(0, 8)} : ${name}`,
    severity: d.triage?.severity ?? d.alert.severity_hint,
    verdict,
    summary: d.investigation?.summary ?? d.triage?.reasoning ?? "Aucune analyse disponible.",
    timeline: d.audit_log.map((e) => ({
      timestamp: e.timestamp,
      description: `${EVENT_LABEL[e.event] ?? e.event}${e.actor.startsWith("human:") ? ` (${e.actor.slice(6)})` : ""}`,
    })),
    affected_files_count: d.alert.signals.files_modified,
    actions_taken: d.action_results,
    mitre_techniques: d.investigation?.mitre_techniques ?? [],
    recommendations,
  };
}

// ------------------------------------------------------------------ données de départ
function seed(): Store {
  const now = Date.now();
  const store: Store = {
    incidents: new Map(),
    listeners: new Set(),
    progressing: new Set(),
    ticker: null,
    spawned: 0,
    lastSpawn: now,
  };
  const put = (d: IncidentDetail) => store.incidents.set(d.incident_id, d);

  // A. Chiffrement massif, validation requise
  {
    const r = rng(11);
    const t0 = now - 4 * MIN;
    const proc: ProcessInfo = {
      pid: 4812, name: "svc-update", exe: "/tmp/.cache/svc-update", cmdline: ["/tmp/.cache/svc-update", "--run", "--quiet"],
      username: "compta", parent_pid: 3920,
    };
    const alert: Alert = {
      id: hex32(r), created_at: iso(t0), window_start: iso(t0 - 6 * SEC), window_end: iso(t0), watched_path: "/srv/partage",
      process: proc,
      signals: signals({
        files_modified: 412, files_renamed: 408, files_deleted: 0, distinct_extensions: 5, new_extensions: [".locked"],
        mean_entropy: 7.96, entropy_delta: 3.9, write_rate_per_sec: 68.7, canary_triggered: true, baseline_mismatches: 412,
        extension_mismatch_count: 63,
      }),
      severity_hint: "critical",
      triggered_rules: ["mass_modification", "write_rate", "high_entropy", "mass_rename", "extension_change", "canary_touched"],
      sample_events: encryptionEvents(r, t0 - 6 * SEC, 6 * SEC, 48, "/srv/partage"),
      reflex_action: "suspend_process",
    };
    const d = base(alert.id, t0, "awaiting_approval", alert, [
      audit(t0, "monitor", "alert_received", { rules: alert.triggered_rules }),
      audit(t0 + 1 * SEC, "monitor", "reflex_applied", { action: "suspend_process", pid: 4812, dry_run: DRY_RUN }),
      audit(t0 + 9 * SEC, "triage", "triage_completed", { verdict: "ransomware", confidence: 0.93 }),
      audit(t0 + 10 * SEC, "investigator", "investigation_started"),
      audit(t0 + 31 * SEC, "investigator", "investigation_completed", { llm_used: true, verdict: "ransomware" }),
      audit(t0 + 32 * SEC, "responder", "actions_proposed", { count: 2 }),
      audit(t0 + 33 * SEC, "responder", "approval_requested"),
    ]);
    d.triage = {
      verdict: "ransomware", confidence: 0.93, severity: "critical", needs_investigation: true,
      reasoning: "412 fichiers modifiés en 6 secondes, entropie moyenne de 7,96 bits/octet, extension .locked ajoutée et fichier leurre touché : c'est la signature d'un chiffrement massif.",
    };
    d.investigation = {
      verdict: "ransomware", confidence: 0.91, mitre_techniques: ["T1486", "T1204"],
      summary: "Le processus svc-update, lancé par soffice.bin quelques secondes avant les premières écritures, a chiffré 412 fichiers du partage. Aucun fichier n'est revenu à son état d'origine et ClamAV n'a pas pu confirmer par signature.",
      findings: [
        { tool: "get_process_tree", summary: "svc-update a été lancé par soffice.bin (PID 3920), 11 secondes avant les premières écritures.", evidence: { pid: 4812, parent: "soffice.bin", parent_pid: 3920, cmdline: "/tmp/.cache/svc-update --run --quiet" } },
        { tool: "check_baseline", summary: "412 des 420 fichiers touchés ne correspondent plus à la baseline : 380 ont disparu, 32 sont nouveaux.", evidence: { missing: 380, unknown: 32, ok: 8 } },
        { tool: "clamav_scan", summary: "ClamAV est indisponible : aucune signature n'a pu être vérifiée.", evidence: { status: "unavailable" } },
        { tool: "get_network_connections", summary: "Aucune connexion sortante suspecte observée pendant la fenêtre.", evidence: { connections: [] } },
      ],
    };
    d.proposed_actions = [
      { action: "kill_process", target: "4812", rationale: "Le processus est suspendu mais toujours en mémoire : l'arrêter empêche toute reprise accidentelle.", destructive: true, requires_approval: true },
      { action: "quarantine_binary", target: "/tmp/.cache/svc-update", rationale: "Isole le programme pour analyse et l'empêche de se relancer.", destructive: true, requires_approval: true },
    ];
    put(d);
  }

  // B. Script suspect, validation requise
  {
    const r = rng(23);
    const t0 = now - 19 * MIN;
    const proc: ProcessInfo = {
      pid: 2231, name: "python3", exe: "/usr/bin/python3", cmdline: ["python3", "/home/stagiaire/test_chiffrement.py"],
      username: "stagiaire", parent_pid: 2190,
    };
    const alert: Alert = {
      id: hex32(r), created_at: iso(t0), window_start: iso(t0 - 5 * SEC), window_end: iso(t0), watched_path: "/srv/partage",
      process: proc,
      signals: signals({
        files_modified: 87, files_renamed: 0, files_deleted: 0, distinct_extensions: 4, mean_entropy: 7.52, entropy_delta: 3.1,
        write_rate_per_sec: 21.4, baseline_mismatches: 87, extension_mismatch_count: 21,
      }),
      severity_hint: "high",
      triggered_rules: ["mass_modification", "high_entropy", "extension_mismatch"],
      sample_events: scriptEvents(r, t0 - 5 * SEC, 5 * SEC, 40, "/srv/partage"),
      reflex_action: "suspend_process",
    };
    const d = base(alert.id, t0, "awaiting_approval", alert, [
      audit(t0, "monitor", "alert_received", { rules: alert.triggered_rules }),
      audit(t0 + 1 * SEC, "monitor", "reflex_applied", { action: "suspend_process", pid: 2231, dry_run: DRY_RUN }),
      audit(t0 + 8 * SEC, "triage", "triage_completed", { verdict: "suspicious", confidence: 0.71 }),
      audit(t0 + 9 * SEC, "investigator", "investigation_started"),
      audit(t0 + 27 * SEC, "investigator", "investigation_completed", { llm_used: true, verdict: "suspicious" }),
      audit(t0 + 28 * SEC, "responder", "actions_proposed", { count: 1 }),
      audit(t0 + 29 * SEC, "responder", "approval_requested"),
    ]);
    d.triage = {
      verdict: "suspicious", confidence: 0.71, severity: "high", needs_investigation: true,
      reasoning: "87 fichiers à entropie élevée en 5 secondes, mais aucun renommage, aucune extension ajoutée et aucun fichier leurre touché.",
    };
    d.investigation = {
      verdict: "suspicious", confidence: 0.68, mitre_techniques: ["T1486"],
      summary: "Un script Python lancé par un utilisateur a réécrit 87 fichiers avec du contenu chiffré. Le nom du script évoque un test, mais l'intention ne peut pas être établie à partir des seules traces.",
      findings: [
        { tool: "get_process_info", summary: "Le script s'exécute depuis /home/stagiaire/test_chiffrement.py, lancé par le compte stagiaire.", evidence: { cmdline: "python3 /home/stagiaire/test_chiffrement.py", username: "stagiaire" } },
        { tool: "check_baseline", summary: "87 fichiers ont changé de contenu ; aucun n'a été renommé ni supprimé.", evidence: { modified: 87, missing: 0 } },
      ],
    };
    d.proposed_actions = [
      { action: "kill_process", target: "2231", rationale: "Arrête le script pour interrompre les écritures. À refuser si l'activité est un test autorisé.", destructive: true, requires_approval: true },
    ];
    put(d);
  }

  // C. Résolu après approbation
  {
    const r = rng(37);
    const t0 = now - 95 * MIN;
    const proc: ProcessInfo = { pid: 4390, name: "svc-update", exe: "/tmp/.cache/svc-update", cmdline: ["/tmp/.cache/svc-update"], username: "compta", parent_pid: 3920 };
    const alert: Alert = {
      id: hex32(r), created_at: iso(t0), window_start: iso(t0 - 5 * SEC), window_end: iso(t0), watched_path: "/srv/partage",
      process: proc,
      signals: signals({ files_modified: 233, files_renamed: 230, distinct_extensions: 4, new_extensions: [".locked"], mean_entropy: 7.94, entropy_delta: 3.7, write_rate_per_sec: 44.1, baseline_mismatches: 233, extension_mismatch_count: 40 }),
      severity_hint: "critical",
      triggered_rules: ["mass_modification", "write_rate", "high_entropy", "mass_rename", "extension_change"],
      sample_events: encryptionEvents(r, t0 - 5 * SEC, 5 * SEC, 44, "/srv/partage", 3),
      reflex_action: "suspend_process",
    };
    const d = base(alert.id, t0, "resolved", alert, [
      audit(t0, "monitor", "alert_received", { rules: alert.triggered_rules }),
      audit(t0 + 1 * SEC, "monitor", "reflex_applied", { action: "suspend_process", pid: 4390, dry_run: DRY_RUN }),
      audit(t0 + 8 * SEC, "triage", "triage_completed", { verdict: "ransomware", confidence: 0.9 }),
      audit(t0 + 24 * SEC, "investigator", "investigation_completed", { llm_used: true, verdict: "ransomware" }),
      audit(t0 + 25 * SEC, "responder", "approval_requested"),
      audit(t0 + 6 * MIN, "human:analyste.demo", "human_decision", { approved: true }),
      audit(t0 + 6 * MIN + 2 * SEC, "responder", "actions_executed", { count: 2, dry_run: DRY_RUN }),
      audit(t0 + 6 * MIN + 5 * SEC, "reporter", "report_generated"),
    ]);
    d.triage = { verdict: "ransomware", confidence: 0.9, severity: "critical", needs_investigation: true, reasoning: "233 fichiers chiffrés en 5 secondes avec l'extension .locked et une entropie moyenne de 7,94 bits/octet." };
    d.investigation = {
      verdict: "ransomware", confidence: 0.88, mitre_techniques: ["T1486"],
      summary: "Même programme que l'incident en cours sur le partage : svc-update a chiffré 233 fichiers avant d'être suspendu.",
      findings: [{ tool: "check_baseline", summary: "233 fichiers ne correspondent plus à la baseline.", evidence: { missing: 210, unknown: 23 } }],
    };
    d.proposed_actions = [
      { action: "kill_process", target: "4390", rationale: "Empêche toute reprise du processus suspendu.", destructive: true, requires_approval: true },
      { action: "quarantine_binary", target: "/tmp/.cache/svc-update", rationale: "Isole le programme pour analyse.", destructive: true, requires_approval: true },
    ];
    d.approval = { approved: true, reviewer: "analyste.demo", comment: "Confirmé sur la machine de test.", decided_at: iso(t0 + 6 * MIN) };
    d.action_results = d.proposed_actions.map((a) => ({
      action: a.action, target: a.target, success: true, dry_run: DRY_RUN,
      detail: `[dry-run] ${ACTION_LABEL[a.action].toLowerCase()} (${a.target})`, executed_at: iso(t0 + 6 * MIN + 2 * SEC),
    }));
    d.report = buildReport(d);
    put(d);
  }

  // D. Faux positif (archivage)
  {
    const r = rng(53);
    const t0 = now - 3 * 60 * MIN;
    const proc: ProcessInfo = { pid: 1877, name: "7z", exe: "/usr/bin/7z", cmdline: ["7z", "a", "sauvegarde_hebdo.zip", "/srv/partage"], username: "backup", parent_pid: 1 };
    const alert: Alert = {
      id: hex32(r), created_at: iso(t0), window_start: iso(t0 - 5 * SEC), window_end: iso(t0), watched_path: "/srv/partage",
      process: proc,
      signals: signals({ files_modified: 31, distinct_extensions: 4, mean_entropy: 7.6, write_rate_per_sec: 6.2 }),
      severity_hint: "medium",
      triggered_rules: ["mass_modification", "high_entropy"],
      sample_events: archiveEvents(r, t0 - 5 * SEC, 5 * SEC, 31, "/srv/partage"),
      reflex_action: null,
    };
    const d = base(alert.id, t0, "false_positive", alert, [
      audit(t0, "monitor", "alert_received", { rules: alert.triggered_rules }),
      audit(t0 + 7 * SEC, "triage", "triage_completed", { verdict: "benign", confidence: 0.9 }),
      audit(t0 + 9 * SEC, "reporter", "report_generated"),
    ]);
    d.triage = { verdict: "benign", confidence: 0.9, severity: "low", needs_investigation: false, reasoning: "Une seule archive .zip est très entropique ; les 30 autres fichiers restent lisibles et aucun n'a été renommé. C'est une sauvegarde, pas un chiffrement." };
    d.report = buildReport(d);
    put(d);
  }

  // E. Investigation en cours, processus non identifié
  {
    const r = rng(71);
    const t0 = now - 50 * SEC;
    const alert: Alert = {
      id: hex32(r), created_at: iso(t0), window_start: iso(t0 - 4 * SEC), window_end: iso(t0), watched_path: "/srv/partage/rh",
      process: null,
      signals: signals({ files_modified: 56, files_renamed: 52, distinct_extensions: 3, new_extensions: [".enc"], mean_entropy: 7.88, entropy_delta: 3.5, write_rate_per_sec: 33.0, baseline_mismatches: 56, extension_mismatch_count: 12 }),
      severity_hint: "high",
      triggered_rules: ["mass_modification", "write_rate", "high_entropy", "mass_rename", "extension_change"],
      sample_events: encryptionEvents(r, t0 - 4 * SEC, 4 * SEC, 36, "/srv/partage/rh", 2),
      reflex_action: null,
    };
    const d = base(alert.id, t0, "investigating", alert, [
      audit(t0, "monitor", "alert_received", { rules: alert.triggered_rules }),
      audit(t0 + 7 * SEC, "triage", "triage_completed", { verdict: "suspicious", confidence: 0.6 }),
      audit(t0 + 8 * SEC, "investigator", "investigation_started"),
    ]);
    d.triage = { verdict: "suspicious", confidence: 0.6, severity: "high", needs_investigation: true, reasoning: "Rafale d'écritures à entropie élevée avec une extension .enc ajoutée. Aucun processus n'a pu être attribué : l'investigation doit le retrouver." };
    put(d);
  }

  // F. Échec : quota du LLM gratuit
  {
    const r = rng(89);
    const t0 = now - 26 * 60 * MIN;
    const proc: ProcessInfo = { pid: 902, name: "sync-agent", exe: "/opt/sync/sync-agent", cmdline: ["/opt/sync/sync-agent"], username: "svc", parent_pid: 1 };
    const alert: Alert = {
      id: hex32(r), created_at: iso(t0), window_start: iso(t0 - 5 * SEC), window_end: iso(t0), watched_path: "/srv/partage",
      process: proc,
      signals: signals({ files_modified: 64, files_renamed: 0, distinct_extensions: 5, mean_entropy: 7.1, write_rate_per_sec: 12.8, baseline_mismatches: 64, extension_mismatch_count: 7 }),
      severity_hint: "medium",
      triggered_rules: ["mass_modification", "extension_mismatch"],
      sample_events: scriptEvents(r, t0 - 5 * SEC, 5 * SEC, 36, "/srv/partage"),
      reflex_action: null,
    };
    const d = base(alert.id, t0, "failed", alert, [
      audit(t0, "monitor", "alert_received", { rules: alert.triggered_rules }),
      audit(t0 + 8 * SEC, "triage", "triage_completed", { verdict: "suspicious", confidence: 0.55 }),
      audit(t0 + 9 * SEC, "investigator", "investigation_started"),
      audit(t0 + 12 * SEC, "investigator", "investigation_completed", { llm_used: false, verdict: "suspicious" }),
    ]);
    d.triage = { verdict: "suspicious", confidence: 0.55, severity: "medium", needs_investigation: true, reasoning: "Modifications en masse avec des contenus incohérents par rapport aux extensions, sans renommage." };
    d.investigation = {
      verdict: "suspicious", confidence: 0.55, mitre_techniques: [],
      summary: "Le modèle de langage était indisponible : cette conclusion vient de la logique de secours du monitor et doit être revue.",
      findings: [{ tool: "deterministic_fallback", summary: "Plusieurs indicateurs de volume et de contenu sont présents, sans preuve d'intention malveillante.", evidence: { fallback_used: true } }],
    };
    d.error = "Quota du modèle Gemini dépassé (erreur 429) : le rapport n'a pas pu être généré. Relancez l'incident quand le quota est rétabli.";
    put(d);
  }
  return store;
}

export function getStore(): Store {
  if (!g.__antiransomStore) g.__antiransomStore = seed();
  return g.__antiransomStore;
}

// ------------------------------------------------------------------ API
export function listSummaries(): IncidentSummary[] {
  return [...getStore().incidents.values()]
    .map(summaryOf)
    .sort((a, b) => b.created_at.localeCompare(a.created_at));
}

export function getDetail(id: string): IncidentDetail | undefined {
  return getStore().incidents.get(id);
}

export function health(): Health {
  return {
    status: "ok",
    data: { uptime_seconds: 0, agent: "anti-ransomware" },
    error: null,
    watcher: true,
    mock: true,
    dry_run: DRY_RUN,
  };
}

export function subscribe(fn: Listener): () => void {
  const s = getStore();
  s.listeners.add(fn);
  return () => s.listeners.delete(fn);
}

function emit(d: IncidentDetail) {
  const s = summaryOf(d);
  getStore().listeners.forEach((fn) => fn(s));
}

export function approve(
  id: string,
  body: ApprovalRequest,
): { ok: true; detail: IncidentDetail } | { ok: false; status: number; detail: string } {
  const d = getDetail(id);
  if (!d) return { ok: false, status: 404, detail: "Incident introuvable." };
  if (d.status !== "awaiting_approval")
    return { ok: false, status: 409, detail: "Aucune action n'attend de validation pour cet incident." };
  const reviewer = body.reviewer.trim();
  if (!reviewer) return { ok: false, status: 422, detail: "Le nom du valideur est obligatoire." };
  const now = Date.now();
  d.approval = { approved: body.approved, reviewer, comment: body.comment?.trim() || null, decided_at: iso(now) };
  d.audit_log.push(audit(now, `human:${reviewer}`, "human_decision", { approved: body.approved }));

  if (!body.approved) {
    d.status = "resolved";
    d.report = buildReport(d);
    d.audit_log.push(audit(now + 1, "reporter", "report_generated"));
    emit(d);
    return { ok: true, detail: d };
  }
  d.status = "responding";
  emit(d);
  setTimeout(() => {
    const t = Date.now();
    d.action_results = d.proposed_actions.map(
      (a): ActionResult => ({
        action: a.action, target: a.target, success: true, dry_run: DRY_RUN,
        detail: `${DRY_RUN ? "[dry-run] " : ""}${ACTION_LABEL[a.action].toLowerCase()}${a.target ? ` (${a.target})` : ""}`,
        executed_at: iso(t),
      }),
    );
    d.audit_log.push(audit(t, "responder", "actions_executed", { count: d.action_results.length, dry_run: DRY_RUN }));
    d.status = "resolved";
    d.report = buildReport(d);
    d.audit_log.push(audit(t + 1, "reporter", "report_generated"));
    emit(d);
  }, 2500);
  return { ok: true, detail: d };
}

// ------------------------------------------------------------------ simulation en direct
const LIVE_PROCS = ["docupdate", "sync-agent", "backupd-x"];

function spawnLive(): IncidentDetail {
  const s = getStore();
  const r = rng(Date.now() & 0xffff);
  const t0 = Date.now();
  const name = pick(r, LIVE_PROCS);
  const pid = 5000 + Math.floor(r() * 3000);
  const files = 150 + Math.floor(r() * 450);
  const alert: Alert = {
    id: hex32(r), created_at: iso(t0), window_start: iso(t0 - 5 * SEC), window_end: iso(t0), watched_path: "/srv/partage",
    process: { pid, name, exe: `/opt/${name}/${name}`, cmdline: [`/opt/${name}/${name}`, "--run"], username: "svc", parent_pid: 1 },
    signals: signals({ files_modified: files, files_renamed: files - 5, distinct_extensions: 5, new_extensions: [".locked"], mean_entropy: 7.9, entropy_delta: 3.8, write_rate_per_sec: 55, baseline_mismatches: files, extension_mismatch_count: Math.floor(files / 7) }),
    severity_hint: "critical",
    triggered_rules: ["mass_modification", "write_rate", "high_entropy", "mass_rename", "extension_change"],
    sample_events: encryptionEvents(r, t0 - 5 * SEC, 5 * SEC, 46, "/srv/partage"),
    reflex_action: "suspend_process",
  };
  const d = base(alert.id, t0, "new", alert, [
    audit(t0, "monitor", "alert_received", { rules: alert.triggered_rules }),
    audit(t0 + 1, "monitor", "reflex_applied", { action: "suspend_process", pid, dry_run: DRY_RUN }),
  ]);
  s.incidents.set(d.incident_id, d);
  s.progressing.add(d.incident_id);
  s.spawned += 1;
  s.lastSpawn = Date.now();
  emit(d);
  return d;
}

function advanceLive(d: IncidentDetail) {
  const t = Date.now();
  const name = d.alert.process?.name ?? "processus";
  const pid = d.alert.process?.pid ?? 0;
  if (d.status === "new") {
    d.status = "triage";
    d.audit_log.push(audit(t, "triage", "triage_started"));
  } else if (d.status === "triage") {
    const triage: TriageResult = {
      verdict: "ransomware", confidence: 0.92, severity: "critical", needs_investigation: true,
      reasoning: `${d.alert.signals.files_modified} fichiers modifiés en quelques secondes, extension .locked ajoutée et entropie moyenne de 7,9 bits/octet.`,
    };
    d.triage = triage;
    d.status = "investigating";
    d.audit_log.push(audit(t, "triage", "triage_completed", { verdict: triage.verdict, confidence: triage.confidence }));
    d.audit_log.push(audit(t + 1, "investigator", "investigation_started"));
  } else if (d.status === "investigating") {
    const inv: InvestigationResult = {
      verdict: "ransomware", confidence: 0.9, mitre_techniques: ["T1486"],
      summary: `Le processus ${name} a chiffré ${d.alert.signals.files_modified} fichiers du partage avant d'être suspendu.`,
      findings: [
        { tool: "get_process_info", summary: `${name} (PID ${pid}) s'exécute depuis /opt/${name}.`, evidence: { pid, exe: d.alert.process?.exe ?? null } },
        { tool: "check_baseline", summary: `${d.alert.signals.baseline_mismatches} fichiers ne correspondent plus à la baseline.`, evidence: { mismatches: d.alert.signals.baseline_mismatches } },
      ],
    };
    const actions: ProposedAction[] = [
      { action: "kill_process", target: String(pid), rationale: "Empêche toute reprise du processus suspendu.", destructive: true, requires_approval: true },
    ];
    d.investigation = inv;
    d.proposed_actions = actions;
    d.status = "awaiting_approval";
    d.audit_log.push(audit(t, "investigator", "investigation_completed", { llm_used: true, verdict: inv.verdict }));
    d.audit_log.push(audit(t + 1, "responder", "actions_proposed", { count: actions.length }));
    d.audit_log.push(audit(t + 2, "responder", "approval_requested"));
    getStore().progressing.delete(d.incident_id);
  }
  emit(d);
}

export function startTicker() {
  const s = getStore();
  if (s.ticker) return;
  s.ticker = setInterval(() => {
    const now = Date.now();
    const next = [...s.progressing].map((id) => s.incidents.get(id)).find((d) => d && d.status !== "awaiting_approval");
    if (next) advanceLive(next);
    else if (s.spawned < 3 && now - s.lastSpawn > 40_000) spawnLive();
  }, 6000);
  // ne pas empêcher l'arrêt du processus Node
  (s.ticker as unknown as { unref?: () => void }).unref?.();
}

/** Actions proposées qui exigent une validation : exposé pour les routes. */
export function countAwaiting(): number {
  return [...getStore().incidents.values()].filter((d) => d.status === "awaiting_approval").length;
}

export type { ActionType, Severity };
