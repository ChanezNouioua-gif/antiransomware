"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useConsole } from "./ConsoleData";

export function TopBar() {
  const { awaiting, live, health, error } = useConsole();
  const path = usePathname();
  const onValid = path.startsWith("/validations");
  return (
    <header className="top">
      <Link href="/" className="brand">
        Console antiransomware
      </Link>
      <nav aria-label="Principale">
        <Link href="/" aria-current={!onValid ? "page" : undefined}>
          Incidents
        </Link>
        <Link href="/validations" aria-current={onValid ? "page" : undefined}>
          Validations{awaiting > 0 && <b className="count" aria-label={`${awaiting} en attente`}>{awaiting}</b>}
        </Link>
      </nav>
      <p className="conn" role="status">
        <span className={`dot${live && !error ? " dot-live" : ""}`} aria-hidden />
        {error ? "API injoignable" : live ? "En direct" : "Actualisation de secours"}
        {health && !health.watcher && <span className="conn-note"> : surveillance inactive</span>}
        {health?.mock && <span className="conn-note"> : données de démonstration</span>}
        {health?.dry_run && <span className="conn-note"> : mode simulation</span>}
      </p>
    </header>
  );
}
