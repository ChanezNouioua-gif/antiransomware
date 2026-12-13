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
# API_BASE_URL=http://127.0.0.1:8080
# DASHBOARD_TENANT_ID=demo
# DASHBOARD_API_KEY=<key obtained at tenant activation>
npm run dev
```

Le front appelle toujours `/api/...`. Les routes Next du serveur ajoutent `X-Tenant-Id` et `Authorization` depuis les variables server-only `DASHBOARD_TENANT_ID` et `DASHBOARD_API_KEY`; aucune clé n'est envoyée au bundle navigateur. Sans `API_BASE_URL`, les routes locales de démonstration restent disponibles.

Pour les alertes créées par le monitor, configure aussi `MONITOR_TENANT_ID` côté backend avec le même tenant ID que `DASHBOARD_TENANT_ID`. Le backend ne déplace jamais automatiquement des incidents existants d'un tenant vers un autre.

## Contrat attendu du backend

| Méthode | Route | Réponse |
|---|---|---|
| GET | `/incidents` | `IncidentSummary[]`, triés du plus récent au plus ancien |
| GET | `/incidents/{id}` | `IncidentDetail` (l'`IncidentState` sérialisé) ; 404 `{"detail": "..."}` si inconnu |
| POST | `/incidents/{id}/approve` | corps `{approved, reviewer, comment?}` ; actuellement 501 car le graphe backend n'implémente pas encore la validation/reprise humaine |
| GET | `/stream` | SSE : événement `incident` dont `data` est un `IncidentSummary`, à chaque changement ; commentaire `: ping` toutes les 15 s |
| GET | `/health` | `{status, watcher, llm, llm_provider, dry_run}` |

Le backend fournit aussi `GET /overview`, `GET /validations`, `GET /reports` et `GET /reports/{id}`. Les types exacts sont dans `src/lib/types.ts` : ils reprennent champ par champ les schémas Pydantic (`schemas/*.py`, `agents/state.py`). Dates en ISO 8601. Pour que le stream marche derrière un proxy, désactiver la mise en tampon (`X-Accel-Buffering: no`).

Côté backend, l'API persiste uniquement les vraies alertes monitorées et les états produits par le graphe. Le backend Render ne peut surveiller que des répertoires sur son propre hôte, pas les fichiers du navigateur ou du poste utilisateur.

## Structure

- `src/lib/` : types, client API, formatage, fausse API
- `src/app/api/` : routes de la fausse API
- `src/app/(console)/` : liste, détail, validations
- `src/app/(report)/` : rapport imprimable
- `src/components/` : Ribbon (ruban d'entropie), Rail, ApprovalPanel, etc.
