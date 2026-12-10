"use client";

import Link from "next/link";
import { useConsole } from "@/components/ConsoleData";

export default function Home() {
  const { incidents, awaiting, loaded } = useConsole();
  const active = incidents.filter((i) => ["new", "triage", "investigating", "responding", "needs_manual_intervention", "reporting"].includes(i.status)).length;
  return (
    <div className="home">
      <h1>Vue d'ensemble</h1>
      {!loaded ? (
        <p className="muted">Chargement…</p>
      ) : (
        <>
          <p className="lead big">
            {awaiting > 0 ? (
              <>
                {awaiting === 1 ? "Une action attend" : `${awaiting} incidents attendent`} votre validation.{" "}
                <Link href="/validations">Ouvrir la file de validation</Link>
              </>
            ) : (
              "Aucune validation en attente."
            )}
          </p>
          <p className="muted">
            {incidents.length} incidents enregistrés, {active} en cours d'analyse. Choisissez un incident dans la liste pour voir ce que le monitor et les agents ont trouvé.
          </p>
        </>
      )}
    </div>
  );
}
