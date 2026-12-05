"use client";

import Link from "next/link";
import {
  ACTION_LABEL,
  EVENT_LABEL,
  RULE_LABEL,
  VERDICT_LABEL,
  actorLabel,
  basename,
  fmtDateTime,
  fmtNum,
  fmtTime,
  headline,
  pct,
  shortId,
  windowSeconds,
} from "@/lib/format";
import type { IncidentDetail } from "@/lib/types";
import { ApprovalPanel } from "./ApprovalPanel";
import { Ribbon } from "./Ribbon";
import { Section, SeverityText, StatusText } from "./ui";

function Signals({ d }: { d: IncidentDetail }) {
  const s = d.alert.signals;
  const rows: [string, string][] = [
    ["Fichiers modifiés", `${fmtNum(s.files_modified)} en ${windowSeconds(d)} s`],
    ["Débit d'écriture", `${fmtNum(s.write_rate_per_sec, 1)} fichiers par seconde`],
    ["Fichiers renommés", fmtNum(s.files_renamed)],
    ["Fichiers supprimés", fmtNum(s.files_deleted)],
    ["Entropie moyenne", s.mean_entropy === null ? "Non mesurée" : `${fmtNum(s.mean_entropy, 2)} bits par octet`],
    ["Extensions distinctes", fmtNum(s.distinct_extensions)],
  ];
  if (s.new_extensions.length) rows.push(["Extensions ajoutées", s.new_extensions.join(", ")]);
  if (s.baseline_mismatches) rows.push(["Écarts avec la référence", `${fmtNum(s.baseline_mismatches)} fichiers`]);
  if (s.extension_mismatch_count) rows.push(["Contenu incohérent avec l'extension", `${fmtNum(s.extension_mismatch_count)} fichiers`]);
  rows.push(["Fichier leurre touché", s.canary_triggered ? "Oui" : "Non"]);
  rows.push(["Détection ClamAV", s.clamav_detections.length ? s.clamav_detections.join(", ") : "Aucune"]);
  return (
    <>
      <ul className="rules">
        {d.alert.triggered_rules.map((r) => (
          <li key={r}>{RULE_LABEL[r] ?? r}</li>
        ))}
      </ul>
      <dl className="facts">
        {rows.map(([k, v]) => (
          <div key={k}>
            <dt>{k}</dt>
            <dd>{v}</dd>
          </div>
        ))}
      </dl>
    </>
  );
}

export function IncidentView({ d, onChange }: { d: IncidentDetail; onChange: (d: IncidentDetail) => void }) {
  const h = headline(d);
  const p = d.alert.process;
  const inv = d.investigation;
  const awaiting = d.status === "awaiting_approval";

  return (
    <article className="incident">
      <header className="inc-head">
        <div>
          <h1>{h.title}</h1>
          <p className="facts-line">{h.facts}</p>
          <p className="inc-meta">
            <SeverityText value={d.severity} />, <StatusText value={d.status} />. Détecté le {fmtDateTime(d.created_at)}, incident <code>{shortId(d.incident_id)}</code>
          </p>
        </div>
        {d.report && (
          <Link className="btn" href={`/incidents/${d.incident_id}/report`}>
            Voir le rapport imprimable
          </Link>
        )}
      </header>

      {d.error && (
        <div className="notice notice-error" role="alert">
          <p>{d.error}</p>
        </div>
      )}

      <Section title="Activité des fichiers" id="s-ribbon">
        <Ribbon events={d.alert.sample_events} />
        <details className="more">
          <summary>Voir les {d.alert.sample_events.length} fichiers de l'échantillon</summary>
          <table className="plain">
            <thead>
              <tr>
                <th scope="col">Heure</th>
                <th scope="col">Événement</th>
                <th scope="col">Fichier</th>
                <th scope="col" className="num">Entropie</th>
              </tr>
            </thead>
            <tbody>
              {d.alert.sample_events.map((e, i) => (
                <tr key={i}>
                  <td>{fmtTime(e.timestamp)}</td>
                  <td>{EVENT_LABEL[e.event_type] ?? e.event_type}</td>
                  <td>
                    <code className="path" title={e.path}>{basename(e.path)}</code>
                    {e.dest_path && <> vers <code className="path">{basename(e.dest_path)}</code></>}
                  </td>
                  <td className="num">{e.entropy === null ? "n/a" : fmtNum(e.entropy, 2)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      </Section>

      <Section title="Ce que le monitor a vu" id="s-signals">
        <Signals d={d} />
      </Section>

      <Section title="Processus responsable" id="s-proc">
        {p ? (
          <dl className="facts">
            <div><dt>Nom</dt><dd>{p.name ?? "Inconnu"} (pid {p.pid})</dd></div>
            <div><dt>Programme</dt><dd><code className="path">{p.exe ?? "Inconnu"}</code></dd></div>
            <div><dt>Utilisateur</dt><dd>{p.username ?? "Inconnu"}</dd></div>
            <div><dt>Ligne de commande</dt><dd><code className="path">{p.cmdline.join(" ") || "Inconnue"}</code></dd></div>
            <div><dt>Réflexe du monitor</dt><dd>{d.alert.reflex_action ? ACTION_LABEL[d.alert.reflex_action] : "Aucun"}</dd></div>
          </dl>
        ) : (
          <p className="muted">Le processus n'a pas pu être identifié : les fichiers ont été touchés trop vite ou le processus s'est arrêté.</p>
        )}
      </Section>

      <Section title="Analyse des agents" id="s-analysis">
        {!d.triage && <p className="muted">Le triage n'a pas encore rendu son verdict.</p>}
        {d.triage && (
          <div className="block">
            <h3>Triage : {VERDICT_LABEL[d.triage.verdict].toLowerCase()}, confiance {pct(d.triage.confidence)}</h3>
            <p>{d.triage.reasoning}</p>
          </div>
        )}
        {inv && (
          <div className="block">
            <h3>Investigation : {VERDICT_LABEL[inv.verdict].toLowerCase()}, confiance {pct(inv.confidence)}</h3>
            <p>{inv.summary}</p>
            {inv.findings.map((f, i) => (
              <details key={i} className="more">
                <summary>{f.summary}</summary>
                <pre className="evidence">{JSON.stringify(f.evidence, null, 2)}</pre>
              </details>
            ))}
            {inv.mitre_techniques.length > 0 && <p className="muted">Techniques MITRE ATT&amp;CK : {inv.mitre_techniques.join(", ")}</p>}
          </div>
        )}
        {d.triage && !inv && d.triage.needs_investigation && <p className="muted">L'investigation est en cours.</p>}
      </Section>

      <Section title="Décision" id="s-decision">
        {awaiting && <ApprovalPanel detail={d} onDone={onChange} />}
        {!awaiting && d.approval && (
          <div className="block">
            <h3>{d.approval.approved ? "Actions approuvées" : "Actions refusées"} par {d.approval.reviewer}</h3>
            <p className="muted">Le {fmtDateTime(d.approval.decided_at)}</p>
            {d.approval.comment && <p>« {d.approval.comment} »</p>}
          </div>
        )}
        {!awaiting && !d.approval && d.proposed_actions.length === 0 && <p className="muted">Aucune action n'a été proposée pour l'instant.</p>}
        {!awaiting && !d.approval && d.proposed_actions.length > 0 && <p className="muted">Les actions proposées n'exigeaient pas de validation.</p>}
        {d.action_results.length > 0 && (
          <ul className="results">
            {d.action_results.map((r, i) => (
              <li key={i}>
                <strong>{ACTION_LABEL[r.action]}</strong>
                {r.target && <code className="path">{r.target}</code>}
                <span className="muted">
                  {r.dry_run ? " Simulé, non exécuté." : r.success ? " Exécuté." : " Échec."} {r.detail}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="Journal d'audit" id="s-audit">
        <ol className="audit">
          {d.audit_log.map((a, i) => (
            <li key={i}>
              <time dateTime={a.timestamp}>{fmtTime(a.timestamp)}</time>
              <span>
                {EVENT_LABEL[a.event] ?? a.event}
                <span className="muted"> par {actorLabel(a.actor)}</span>
              </span>
            </li>
          ))}
        </ol>
      </Section>
    </article>
  );
}
