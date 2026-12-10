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

Tests locaux :

```bash
npm ci
npm run typecheck
npm run build
```

Docker :

```bash
docker build \
  --build-arg API_BASE_URL=http://host.docker.internal:8000 \
  -t antiransomware-frontend .
docker run --rm -p 3000:3000 \
  -e PORT=3000 \
  -e API_BASE_URL=http://host.docker.internal:8000 \
  antiransomware-frontend
```

PowerShell utilise les mêmes commandes Docker avec les lignes en accent grave ou une seule ligne. Sur Linux/Docker Desktop, `host.docker.internal` peut être remplacé par l'adresse réseau du backend si nécessaire.

Pour la console Render, définir `API_BASE_URL` dans les variables de build et d'exécution du service frontend sur l'origine publique du backend (sans slash final). Le Dockerfile frontend accepte cette valeur comme argument de build. Les appels existants de liste, détail, validation, santé et SSE sont alors relayés vers FastAPI. Les statistiques de la vue d'ensemble sont calculées à partir des incidents réels; la file de validation utilise leur statut; le rapport imprimable lit le rapport inclus dans le détail.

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
