import type { ReactNode } from "react";
import { SEVERITY_LABEL, STATUS_LABEL, VERDICT_LABEL } from "@/lib/format";
import type { IncidentStatus, Severity, Verdict } from "@/lib/types";

export function SeverityText({ value }: { value: Severity | null }) {
  if (!value) return <span className="sev sev-none">Non évaluée</span>;
  return <span className={`sev sev-${value}`}>{SEVERITY_LABEL[value]}</span>;
}

export function StatusText({ value }: { value: IncidentStatus }) {
  return <span className={`status status-${value}`}>{STATUS_LABEL[value]}</span>;
}

export function VerdictText({ value }: { value: Verdict | null }) {
  return <>{value ? VERDICT_LABEL[value] : "Pas encore de verdict"}</>;
}

/** Section à titre dans la marge gauche (empilé au-dessus sur mobile). */
export function Section({ title, children, id }: { title: string; children: ReactNode; id?: string }) {
  return (
    <section className="sec" aria-labelledby={id}>
      <h2 id={id}>{title}</h2>
      <div className="sec-body">{children}</div>
    </section>
  );
}
