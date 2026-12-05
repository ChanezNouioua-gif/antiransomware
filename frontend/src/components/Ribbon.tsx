import { ENTROPY_THRESHOLD, EVENT_LABEL, basename, fmtNum } from "@/lib/format";
import type { FileEventRecord } from "@/lib/types";

const MAX = 8; // bits/octet

/** Une barre par fichier touché, dans l'ordre. Plus elle est haute et rouge, plus le contenu ressemble à du chiffré. */
export function Ribbon({ events, compact = false }: { events: FileEventRecord[]; compact?: boolean }) {
  const measured = events.filter((e) => e.entropy !== null);
  const above = measured.filter((e) => (e.entropy as number) >= ENTROPY_THRESHOLD).length;
  const summary =
    measured.length === 0
      ? "Aucune entropie mesurée sur cet échantillon."
      : `${above} fichiers sur ${measured.length} mesurés dépassent le seuil de ${fmtNum(ENTROPY_THRESHOLD, 1)} bits par octet.`;
  return (
    <figure className={`ribbon${compact ? " ribbon-compact" : ""}`}>
      <div className="ribbon-plot" role="img" aria-label={summary}>
        <div className="ribbon-threshold" style={{ bottom: `${(ENTROPY_THRESHOLD / MAX) * 100}%` }}>
          <span>{fmtNum(ENTROPY_THRESHOLD, 1)}</span>
        </div>
        {events.map((e, i) => {
          const v = e.entropy;
          const h = v === null ? 6 : Math.max(6, (v / MAX) * 100);
          const heat = v === null ? 0 : Math.min(100, Math.max(0, ((v - 4.5) / (MAX - 4.5)) * 100));
          return (
            <i
              key={i}
              className={v === null ? "bar bar-none" : "bar"}
              style={{ height: `${h}%`, ["--heat" as string]: `${heat}%` }}
              title={`${EVENT_LABEL[e.event_type] ?? e.event_type} ${basename(e.path)}${v === null ? "" : ` : ${fmtNum(v, 2)} bits/octet`}`}
            />
          );
        })}
      </div>
      {!compact && (
        <figcaption>
          {summary} Chaque barre est un fichier touché, dans l'ordre d'arrivée ; la ligne pointillée marque le seuil du monitor.
        </figcaption>
      )}
    </figure>
  );
}
