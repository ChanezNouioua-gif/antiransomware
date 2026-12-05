"use client";

import { use, useEffect, useState } from "react";
import { useConsole } from "@/components/ConsoleData";
import { IncidentView } from "@/components/IncidentView";
import { ApiError, api } from "@/lib/api";
import type { IncidentDetail } from "@/lib/types";
import Link from "next/link";

export default function IncidentPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = use(params);
  const { incidents } = useConsole();
  const statusKey = incidents.find((i) => i.incident_id === id)?.status ?? "";
  const [detail, setDetail] = useState<IncidentDetail | null>(null);
  const [error, setError] = useState<{ id: string; status: number; msg: string } | null>(null);

  useEffect(() => {
    let alive = true;
    api
      .incident(id)
      .then((d) => alive && (setDetail(d), setError(null)))
      .catch((e: Error) => alive && setError({ id, status: e instanceof ApiError ? e.status : 0, msg: e.message }));
    return () => {
      alive = false;
    };
  }, [id, statusKey]);

  if (error && error.id === id)
    return (
      <div className="home">
        <h1>{error.status === 404 ? "Incident introuvable" : "Impossible de charger l'incident"}</h1>
        <p className="muted">{error.msg}</p>
        <Link href="/">Retour à la vue d'ensemble</Link>
      </div>
    );
  if (!detail || detail.incident_id !== id) return <p className="muted pad">Chargement de l'incident…</p>;
  return <IncidentView d={detail} onChange={setDetail} />;
}
