# Console antiransomware (front)

Next.js 16 (App Router), React 19, TypeScript. Écrans : liste des incidents en direct, détail d'un incident, validation humaine, rapport imprimable (Imprimer → PDF).

## Lancer avec la fausse API (aucun backend nécessaire)

```bash
npm install
npm run dev        # http://localhost:3000
```

Les données de démonstration viennent de `src/lib/mock/store.ts` (6 incidents + de nouveaux incidents « en direct » toutes les ~40 s). L'approbation fonctionne et reste en mémoire jusqu'au redémarrage.

## Brancher le vrai backend FastAPI

```bash
cp .env.example .env.local
# dans .env.local : API_BASE_URL=http://127.0.0.1:8000
npm run dev
```

Le front appelle toujours `/api/...` ; `next.config.mjs` réécrit ces appels vers `API_BASE_URL` quand elle est définie (pas de CORS à configurer). Sans cette variable, ce sont les routes `src/app/api/*` (fausse API) qui répondent.

## Contrat attendu du backend

| Méthode | Route | Réponse |
|---|---|---|
| GET | `/incidents` | `IncidentSummary[]`, triés du plus récent au plus ancien |
| GET | `/incidents/{id}` | `IncidentDetail` (l'`IncidentState` sérialisé) ; 404 `{"detail": "..."}` si inconnu |
| POST | `/incidents/{id}/approve` | corps `{approved, reviewer, comment?}` → `IncidentDetail` ; 404 / 409 (pas en attente de validation) / 422 (reviewer vide) avec `{"detail": "..."}` |
| GET | `/stream` | SSE : événement `incident` dont `data` est un `IncidentSummary`, à chaque changement ; commentaire `: ping` toutes les 15 s |
| GET | `/health` | `{status, watcher, llm, llm_provider, dry_run}` |

Les types exacts sont dans `src/lib/types.ts` : ils reprennent champ par champ les schémas Pydantic (`schemas/*.py`, `agents/state.py`). Dates en ISO 8601. Pour que le stream marche derrière un proxy, désactiver la mise en tampon (`X-Accel-Buffering: no`).

Côté FastAPI, penser à : `StreamingResponse(..., media_type="text/event-stream")`, `IncidentSummary` pour la liste, et reprendre le thread LangGraph avec `Command(resume=...)` dans `/approve`.

## Structure

- `src/lib/` : types, client API, formatage, fausse API
- `src/app/api/` : routes de la fausse API
- `src/app/(console)/` : liste, détail, validations
- `src/app/(report)/` : rapport imprimable
- `src/components/` : Ribbon (ruban d'entropie), Rail, ApprovalPanel, etc.
