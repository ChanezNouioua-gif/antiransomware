import type {
  ActionType,
  IncidentDetail,
  IncidentStatus,
  Severity,
  Verdict,
} from "./types";

/** Seuil d'entropie du monitor (ENTROPY_THRESHOLD dans .env, 7,5 bits/octet par défaut). */
export const ENTROPY_THRESHOLD = 7.5;

export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critique",
  high: "Élevée",
  medium: "Moyenne",
  low: "Faible",
};

export const VERDICT_LABEL: Record<Verdict, string> = {
  ransomware: "Ransomware",
  suspicious: "Suspect",
  benign: "Bénin",
  unknown: "Indéterminé",
};

export const STATUS_LABEL: Record<IncidentStatus, string> = {
  new: "Reçu",
  triage: "Triage en cours",
  investigating: "Investigation en cours",
  awaiting_approval: "Validation requise",
  responding: "Réponse en cours",
  needs_manual_intervention: "Intervention manuelle requise",
  reporting: "Rapport en cours",
  resolved: "Résolu",
  false_positive: "Faux positif",
  failed: "Échec",
};

export const ACTIVE_STATUSES: IncidentStatus[] = [
  "new",
  "triage",
  "investigating",
  "responding",
  "needs_manual_intervention",
  "reporting",
];
export const DONE_STATUSES: IncidentStatus[] = ["resolved", "false_positive"];

export const ACTION_LABEL: Record<ActionType, string> = {
  suspend_process: "Suspendre le processus",
  resume_process: "Reprendre le processus",
  kill_process: "Arrêter le processus",
  quarantine_binary: "Mettre le programme en quarantaine",
  isolate_host: "Isoler la machine du réseau",
  restore_from_snapshot: "Restaurer depuis un instantané",
  no_action: "Aucune action",
};

export const RULE_LABEL: Record<string, string> = {
  mass_modification: "Modifications en masse",
  write_rate: "Débit d'écriture anormal",
  mass_rename: "Renommages en masse",
  high_entropy: "Contenu chiffré (entropie élevée)",
  extension_change: "Extension ajoutée à de nombreux fichiers",
  extension_mismatch: "Contenu incohérent avec l'extension",
  canary_touched: "Fichier leurre touché",
};

export const EVENT_LABEL: Record<string, string> = {
  alert_received: "Alerte reçue du monitor",
  reflex_applied: "Réflexe de suspension appliqué",
  triage_started: "Triage démarré",
  triage_completed: "Triage terminé",
  investigation_started: "Investigation démarrée",
  investigation_completed: "Investigation terminée",
  actions_proposed: "Actions proposées",
  approval_requested: "Validation humaine demandée",
  human_decision: "Décision humaine",
  actions_executed: "Actions exécutées",
  report_generated: "Rapport généré",
};

export function actorLabel(actor: string): string {
  if (actor.startsWith("human:")) return actor.slice(6);
  const map: Record<string, string> = {
    monitor: "Monitor",
    triage: "Agent de triage",
    investigator: "Agent d'investigation",
    responder: "Agent de réponse",
    reporter: "Agent de rapport",
  };
  return map[actor] ?? actor;
}

export function shortId(id: string): string {
  return id.slice(0, 8);
}

export function relTime(iso: string, now: number = Date.now()): string {
  const s = Math.max(0, Math.round((now - new Date(iso).getTime()) / 1000));
  if (s < 45) return "à l'instant";
  const m = Math.round(s / 60);
  if (m < 60) return `il y a ${m} min`;
  const h = Math.round(m / 60);
  if (h < 24) return `il y a ${h} h`;
  return `il y a ${Math.round(h / 24)} j`;
}

export function fmtDateTime(iso: string): string {
  return new Date(iso).toLocaleString("fr-FR", {
    day: "2-digit",
    month: "2-digit",
    year: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function fmtTime(iso: string): string {
  return new Date(iso).toLocaleTimeString("fr-FR", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
}

export const fmtNum = (n: number, digits = 0): string =>
  n.toLocaleString("fr-FR", { minimumFractionDigits: digits, maximumFractionDigits: digits });

export const pct = (x: number): string => `${Math.round(x * 100)} %`;

export function windowSeconds(d: IncidentDetail): number {
  const ms = new Date(d.alert.window_end).getTime() - new Date(d.alert.window_start).getTime();
  return Math.max(1, Math.round(ms / 1000));
}

export function basename(path: string): string {
  const i = Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\"));
  return i === -1 ? path : path.slice(i + 1);
}

/** Phrase d'ouverture d'un incident, construite uniquement à partir des faits de l'alerte et des verdicts. */
export function headline(d: IncidentDetail): { title: string; facts: string } {
  const verdict = d.investigation?.verdict ?? d.triage?.verdict ?? null;
  const title =
    verdict === "ransomware"
      ? "Chiffrement massif de fichiers"
      : verdict === "suspicious"
        ? "Activité suspecte sur les fichiers"
        : verdict === "benign"
          ? "Activité normale, faux positif probable"
          : "Alerte du monitor en cours d'analyse";
  const s = d.alert.signals;
  const facts = `${fmtNum(s.files_modified)} fichiers modifiés en ${windowSeconds(d)} s dans ${d.watched_path}`;
  return { title, facts };
}
