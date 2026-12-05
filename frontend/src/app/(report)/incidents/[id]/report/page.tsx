"use client";

import Link from "next/link";
import { use, useEffect, useState } from "react";
import { Ribbon } from "@/components/Ribbon";
import { ApiError, api } from "@/lib/api";
import { ACTION_LABEL, SEVERITY_LABEL, VERDICT_LABEL, fmtDateTime, fmtNum, fmtTime, shortId } from "@/lib/format";
import type { IncidentDetail } from "@/lib/types";

export default function ReportPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const [d, setD] = useState<IncidentDetail | null>(null);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    api.incident(id).then(setD).catch((e: Error) => setErr(e instanceof ApiError && e.status === 404 ? "Incident introuvable." : e.message));
  }, [id]);

  if (err) return <p className="pad">{err} <Link href="/">Retour à la console</Link></p>;
  if (!d) return <p className="pad muted">Chargement du rapport…</p>;
  const r = d.report;
  if (!r)
    return (
      <div className="pad">
        <h1>Rapport pas encore disponible</h1>
        <p>Le rapport est généré une fois l'incident traité.</p>
        <Link href={`/incidents/${id}`}>Retour à l'incident</Link>
      </div>
    );

  return (
    <>
      <div className="report-bar no-print">
        <Link href={`/incidents/${id}`}>Retour à l'incident</Link>
        <button type="button" className="btn btn-primary" onClick={() => window.print()}>
          Imprimer ou enregistrer en PDF
        </button>
      </div>
      <article className="sheet">
        <p className="sheet-kicker">Rapport d'incident {shortId(r.incident_id)}, généré le {fmtDateTime(r.generated_at)}</p>
        <h1>{r.title}</h1>
        <dl className="sheet-facts">
          <div><dt>Gravité</dt><dd>{SEVERITY_LABEL[r.severity]}</dd></div>
          <div><dt>Verdict</dt><dd>{VERDICT_LABEL[r.verdict]}</dd></div>
          <div><dt>Fichiers touchés</dt><dd>{fmtNum(r.affected_files_count)}</dd></div>
          <div><dt>Dossier surveillé</dt><dd><code>{d.watched_path}</code></dd></div>
        </dl>

        <h2>Résumé</h2>
        <p>{r.summary}</p>

        <h2>Activité des fichiers</h2>
        <Ribbon events={d.alert.sample_events} />

        <h2>Chronologie</h2>
        <ol className="audit">
          {r.timeline.map((t, i) => (
            <li key={i}>
              <time dateTime={t.timestamp}>{fmtTime(t.timestamp)}</time>
              <span>{t.description}</span>
            </li>
          ))}
        </ol>

        <h2>Actions menées</h2>
        {r.actions_taken.length === 0 ? (
          <p>Aucune action n'a été menée.</p>
        ) : (
          <ul className="results">
            {r.actions_taken.map((a, i) => (
              <li key={i}>
                <strong>{ACTION_LABEL[a.action]}</strong>
                {a.target && <code className="path">{a.target}</code>}
                <span> {a.dry_run ? "Simulé, non exécuté." : a.success ? "Exécuté." : "Échec."} {a.detail}</span>
              </li>
            ))}
          </ul>
        )}
        {d.approval && (
          <p>
            Décision humaine : {d.approval.approved ? "actions approuvées" : "actions refusées"} par {d.approval.reviewer} le {fmtDateTime(d.approval.decided_at)}
            {d.approval.comment ? ` (« ${d.approval.comment} »)` : ""}.
          </p>
        )}

        {r.mitre_techniques.length > 0 && (
          <>
            <h2>Techniques MITRE ATT&amp;CK</h2>
            <p>{r.mitre_techniques.join(", ")}</p>
          </>
        )}

        <h2>Recommandations</h2>
        <ul>
          {r.recommendations.map((x, i) => (
            <li key={i}>{x}</li>
          ))}
        </ul>
      </article>
    </>
  );
}
