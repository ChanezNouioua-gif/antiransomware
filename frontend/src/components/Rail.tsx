"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import { useEffect, useState } from "react";
import { basename, relTime } from "@/lib/format";
import type { IncidentSummary } from "@/lib/types";
import { useConsole } from "./ConsoleData";
import { SeverityText, StatusText } from "./ui";

function useNow(ms = 20000) {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), ms);
    return () => clearInterval(t);
  }, [ms]);
  return now;
}

type Filter = "all" | "todo" | "done";

function title(i: IncidentSummary) {
  return i.process_name ?? basename(i.watched_path);
}

export function Rail() {
  const { incidents, loaded, error, fresh, refresh } = useConsole();
  const params = useParams<{ id?: string }>();
  const now = useNow();
  const [filter, setFilter] = useState<Filter>("all");

  const shown = incidents.filter((i) =>
    filter === "all" ? true : filter === "todo" ? i.status !== "resolved" && i.status !== "false_positive" : i.status === "resolved" || i.status === "false_positive",
  );

  return (
    <aside className="rail" aria-label="Liste des incidents">
      <div className="seg" role="group" aria-label="Filtrer">
        {([["all", "Tous"], ["todo", "Ouverts"], ["done", "Clos"]] as const).map(([k, l]) => (
          <button key={k} type="button" aria-pressed={filter === k} onClick={() => setFilter(k)}>
            {l}
          </button>
        ))}
      </div>
      {error && (
        <div className="notice notice-error">
          <p>{error}</p>
          <button type="button" className="btn" onClick={refresh}>
            Réessayer
          </button>
        </div>
      )}
      {!loaded && !error && <p className="muted pad">Chargement des incidents…</p>}
      {loaded && !error && shown.length === 0 && (
        <p className="muted pad">{filter === "all" ? "Aucun incident pour l'instant. Le monitor surveille les dossiers configurés." : "Aucun incident dans cette vue."}</p>
      )}
      <ul className="rows">
        {shown.map((i) => (
          <li key={i.incident_id} className={fresh.has(i.incident_id) ? "arrive" : undefined}>
            <Link
              href={`/incidents/${i.incident_id}`}
              className={`row row-${i.severity ?? "none"}`}
              aria-current={params.id === i.incident_id ? "page" : undefined}
            >
              <span className="row-title">{title(i)}</span>
              <span className="row-meta">
                <SeverityText value={i.severity} />, {relTime(i.created_at, now)}
              </span>
              <StatusText value={i.status} />
            </Link>
          </li>
        ))}
      </ul>
    </aside>
  );
}
