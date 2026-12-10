"use client";

import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { api } from "@/lib/api";
import type { Health, IncidentSummary } from "@/lib/types";

interface Ctx {
  incidents: IncidentSummary[];
  loaded: boolean;
  error: string | null;
  live: boolean;
  fresh: Set<string>;
  health: Health | null;
  awaiting: number;
  refresh: () => void;
}

const C = createContext<Ctx | null>(null);

export function useConsole(): Ctx {
  const v = useContext(C);
  if (!v) throw new Error("useConsole doit être utilisé dans <ConsoleData>");
  return v;
}

export function ConsoleData({ children }: { children: ReactNode }) {
  const [incidents, setIncidents] = useState<IncidentSummary[]>([]);
  const [loaded, setLoaded] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [live, setLive] = useState(false);
  const [fresh, setFresh] = useState<Set<string>>(new Set());
  const [health, setHealth] = useState<Health | null>(null);
  const known = useRef<Set<string>>(new Set());

  const refresh = useCallback(() => {
    api
      .incidents()
      .then((list) => {
        list.forEach((i) => known.current.add(i.incident_id));
        setIncidents(list);
        setError(null);
      })
      .catch((e: Error) => setError(e.message || "Impossible de joindre l'API."))
      .finally(() => setLoaded(true));
  }, []);

  useEffect(() => {
    refresh();
    api.health().then(setHealth).catch(() => setHealth(null));
  }, [refresh]);

  useEffect(() => {
    const es = new EventSource("/api/stream");
    let fallbackPoll: ReturnType<typeof setInterval> | null = null;
    es.onopen = () => {
      setLive(true);
      if (fallbackPoll) {
        clearInterval(fallbackPoll);
        fallbackPoll = null;
      }
      refresh(); // rattrape ce qui a pu être manqué pendant une coupure
    };
    es.onerror = () => {
      setLive(false);
      if (!fallbackPoll) {
        fallbackPoll = setInterval(() => {
          refresh();
          api.health().then(setHealth).catch(() => setHealth(null));
        }, 15_000);
      }
    };
    es.addEventListener("incident", (ev) => {
      let s: IncidentSummary;
      try {
        s = JSON.parse((ev as MessageEvent).data) as IncidentSummary;
      } catch {
        setError("Le flux temps réel a renvoyé un événement invalide.");
        refresh();
        return;
      }
      const isNew = !known.current.has(s.incident_id);
      known.current.add(s.incident_id);
      setIncidents((prev) => {
        const rest = prev.filter((i) => i.incident_id !== s.incident_id);
        return [s, ...rest].sort((a, b) => b.created_at.localeCompare(a.created_at));
      });
      if (isNew) {
        setFresh((f) => new Set(f).add(s.incident_id));
        setTimeout(
          () =>
            setFresh((f) => {
              const n = new Set(f);
              n.delete(s.incident_id);
              return n;
            }),
          2500,
        );
      }
    });
    return () => {
      es.close();
      if (fallbackPoll) clearInterval(fallbackPoll);
    };
  }, [refresh]);

  const awaiting = incidents.filter((i) => i.status === "awaiting_approval").length;
  const value = useMemo(
    () => ({ incidents, loaded, error, live, fresh, health, awaiting, refresh }),
    [incidents, loaded, error, live, fresh, health, awaiting, refresh],
  );
  return <C.Provider value={value}>{children}</C.Provider>;
}
