"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { ApprovalPanel } from "@/components/ApprovalPanel";
import { useConsole } from "@/components/ConsoleData";
import { SeverityText } from "@/components/ui";
import { api } from "@/lib/api";
import { basename, headline, relTime } from "@/lib/format";
import type { IncidentDetail } from "@/lib/types";

export default function Validations() {
  const { incidents, loaded } = useConsole();
  const ids = incidents.filter((i) => i.status === "awaiting_approval").map((i) => i.incident_id);
  const key = ids.join(",");
  const [details, setDetails] = useState<Record<string, IncidentDetail>>({});
  const [detailErrors, setDetailErrors] = useState<Record<string, string>>({});
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    let alive = true;
    ids.forEach((id) => {
      if (!details[id]) {
        setDetailErrors((errors) => {
          const next = { ...errors };
          delete next[id];
          return next;
        });
        api
          .incident(id)
          .then((d) => alive && setDetails((m) => ({ ...m, [id]: d })))
          .catch((e: Error) =>
            alive && setDetailErrors((m) => ({ ...m, [id]: e.message || "Impossible de charger cet incident." })),
          );
      }
    });
    return () => {
      alive = false;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, retry]);

  return (
    <div className="queue">
      <h1>Validations en attente</h1>
      {!loaded && <p className="muted">Chargement…</p>}
      {loaded && ids.length === 0 && <p className="lead big">Rien à valider. Les nouvelles demandes apparaîtront ici dès qu'un agent propose une action.</p>}
      {ids.map((id) => {
        const d = details[id];
        const s = incidents.find((i) => i.incident_id === id)!;
        if (!d)
          return (
            <div key={id} className={detailErrors[id] ? "notice notice-error" : "muted"}>
              {detailErrors[id] ? (
                <>
                  <p>{detailErrors[id]}</p>
                  <button type="button" className="btn" onClick={() => setRetry((value) => value + 1)}>
                    Réessayer
                  </button>
                </>
              ) : (
                <p>Chargement de {s.process_name ?? basename(s.watched_path)}…</p>
              )}
            </div>
          );
        const h = headline(d);
        return (
          <section key={id} className="q-item">
            <header>
              <h2>
                <Link href={`/incidents/${id}`}>{h.title}</Link>
              </h2>
              <p className="facts-line">{h.facts}</p>
              <p className="inc-meta">
                <SeverityText value={d.severity} />, {relTime(d.created_at)}
                {d.alert.process && <>, processus {d.alert.process.name} (pid {d.alert.process.pid})</>}
              </p>
              {d.investigation && <p>{d.investigation.summary}</p>}
            </header>
            <ApprovalPanel
              detail={d}
              onDone={(nd) => setDetails((m) => ({ ...m, [id]: nd }))}
            />
          </section>
        );
      })}
    </div>
  );
}
