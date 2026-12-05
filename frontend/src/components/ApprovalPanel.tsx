"use client";

import { useEffect, useState } from "react";
import { api } from "@/lib/api";
import { ACTION_LABEL } from "@/lib/format";
import type { IncidentDetail } from "@/lib/types";
import { useConsole } from "./ConsoleData";

type Pending = "approve" | "refuse" | null;

export function ApprovalPanel({ detail, onDone }: { detail: IncidentDetail; onDone: (d: IncidentDetail) => void }) {
  const { health } = useConsole();
  const [reviewer, setReviewer] = useState("");
  const [comment, setComment] = useState("");
  const [pending, setPending] = useState<Pending>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [touched, setTouched] = useState(false);

  useEffect(() => {
    try {
      setReviewer(localStorage.getItem("ar.reviewer") ?? "");
    } catch {
      /* stockage indisponible */
    }
  }, []);

  const nameMissing = touched && reviewer.trim() === "";
  const destructive = detail.proposed_actions.filter((a) => a.destructive);

  async function submit(approved: boolean) {
    setTouched(true);
    if (!reviewer.trim()) {
      setPending(null);
      return;
    }
    try {
      localStorage.setItem("ar.reviewer", reviewer.trim());
    } catch {
      /* ignoré */
    }
    setBusy(true);
    setErr(null);
    try {
      onDone(await api.approve(detail.incident_id, { approved, reviewer: reviewer.trim(), comment: comment.trim() || null }));
    } catch (e) {
      setErr((e as Error).message);
      setPending(null);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="decision">
      <h3>Votre décision est attendue</h3>
      <p className="lead">
        L'agent de réponse propose {detail.proposed_actions.length > 1 ? `${detail.proposed_actions.length} actions` : "une action"}.
        {destructive.length > 0 && " Certaines sont difficiles à annuler : relisez-les avant de valider."}
      </p>
      <ol className="actions">
        {detail.proposed_actions.map((a, i) => (
          <li key={i}>
            <strong>{ACTION_LABEL[a.action]}</strong>
            {a.target && <code className="path">{a.target}</code>}
            {a.destructive && <span className="tag">Difficile à annuler</span>}
            <p>{a.rationale}</p>
          </li>
        ))}
      </ol>
      {health?.dry_run && (
        <p className="notice notice-info">Le mode simulation est actif : la décision sera journalisée, mais aucune action ne sera exécutée sur la machine.</p>
      )}
      <div className="field">
        <label htmlFor={`rv-${detail.incident_id}`}>Votre nom</label>
        <input
          id={`rv-${detail.incident_id}`}
          value={reviewer}
          onChange={(e) => setReviewer(e.target.value)}
          autoComplete="name"
          aria-invalid={nameMissing}
          aria-describedby={nameMissing ? `rv-err-${detail.incident_id}` : undefined}
        />
        {nameMissing && (
          <p id={`rv-err-${detail.incident_id}`} className="field-error">
            Indiquez votre nom : il est enregistré dans le journal d'audit.
          </p>
        )}
      </div>
      <div className="field">
        <label htmlFor={`cm-${detail.incident_id}`}>Commentaire (facultatif)</label>
        <textarea id={`cm-${detail.incident_id}`} rows={2} value={comment} onChange={(e) => setComment(e.target.value)} />
      </div>
      {err && <p className="notice notice-error" role="alert">{err}</p>}
      <div className="btns">
        {pending === null ? (
          <>
            <button type="button" className="btn btn-primary" onClick={() => (reviewer.trim() ? setPending("approve") : setTouched(true))}>
              Approuver les actions
            </button>
            <button type="button" className="btn" onClick={() => (reviewer.trim() ? setPending("refuse") : setTouched(true))}>
              Refuser
            </button>
          </>
        ) : (
          <>
            <button type="button" className={`btn ${pending === "approve" ? "btn-primary" : "btn-danger"}`} disabled={busy} onClick={() => submit(pending === "approve")}>
              {busy ? "Envoi…" : pending === "approve" ? "Confirmer l'approbation" : "Confirmer le refus"}
            </button>
            <button type="button" className="btn" disabled={busy} onClick={() => setPending(null)}>
              Annuler
            </button>
          </>
        )}
      </div>
    </div>
  );
}
