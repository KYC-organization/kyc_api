# Documentation d'intégration Frontend — SikaID (Architecture 3 sites)

Ce dossier rassemble les contrats exacts d'intégration entre les **3 sites web SikaID** et le backend Django/DRF (`api.sikaid.com` en production, `http://localhost:8000` en local). Toutes les routes, cookies, codes d'erreur, permissions RBAC et structures JSON décrits ici correspondent strictement au code source du dépôt.

---

## 1. Vue d'ensemble des 3 sites web face à l'API unique

Le backend SikaID est un **monolithe API JSON uniquement** (`JSONRenderer`, aucun template HTML applicatif hors Swagger/ReDoc). Il sert trois frontends distincts :

| Site web (Prod) | Port dev recommandé | Rôle principal | Mécanisme d'authentification | Surface API consommée |
|---|---|---|---|---|
| **Site 1 — Portail Client** (`app.sikaid.com`) | `http://localhost:3000` | Onboarding, dashboard KYC/usage, clés API, webhooks, facturation, équipe & RBAC | Cookies (`sessionid`, `csrftoken`, `sikaid_preauth`) + MFA TOTP | `/api/v1/auth/...`, `/api/v1/onboarding/...`, `/api/v1/invitations/...`, `/api/v1/companies/{company_id}/...` |
| **Site 2 — Back-Office Interne** (`admin.sikaid.com`) | `http://localhost:3001` | Gouvernance interne, revue dossiers KYB, staff, plans/factures internes, audit global, support multi-tenant | Cookies (`sessionid`, `csrftoken`, `sikaid_preauth`) + **MFA TOTP obligatoire** + rôle interne actif | `/api/v1/auth/...`, `/api/v1/internal/...` |
| **Site 3 — Vitrine & Doc B2B** (`sikaid.com` / `docs.sikaid.com`) | `http://localhost:3002` | Présentation produit, documentation développeurs B2B machine-à-machine | Aucune session utilisateur dans la vitrine ; doc centrée sur `Authorization: Api-Key <secret>` | Documentation des routes B2B (`/api/v1/verifications...`, `/api/v1/webhooks...`, `/api/v1/usage/...`, `/api/v1/api-keys/me`, `/api/v1/health`) |

### Recommandation d'architecture Frontend : Monorepo à builds séparés
Il est fortement recommandé d'organiser le Frontend en **monorepo** (par ex. Turborepo / pnpm workspaces) avec :
- **Packages partagés** (`packages/ui`, `packages/api-client`, `packages/auth-kit`) : composants UI, intercepteur HTTP (`credentials: "include"` + `X-CSRFToken`), machine à états Auth/MFA et types TypeScript générés depuis OpenAPI.
- **3 applications déployées séparément** (`apps/portal`, `apps/admin`, `apps/web`) :
  - Builds et déploiements indépendants sur `app.sikaid.com`, `admin.sikaid.com` et `sikaid.com`.
  - **Cloisonnement strict de bundle** : le code des écrans `/api/v1/internal/...` ne doit jamais être embarqué dans le bundle du Portail Client ni dans celui de la Vitrine publique.

---

## 2. Configuration locale `.env`, CORS et règle critique des cookies

### 2.1 Variables `.env` côté backend en développement
Dans le fichier `.env` local (copié depuis `.env.example`), déclarer explicitement toutes les origines Frontend locales (séparées par des virgules, sans slash final) :

```env
CORS_ALLOWED_ORIGINS=http://localhost:3000,http://localhost:3001,http://localhost:3002
CSRF_TRUSTED_ORIGINS=http://localhost:3000,http://localhost:3001,http://localhost:3002
OPENAPI_DOCS_ENABLED=true
```

Paramètres backend actifs (vérifiés dans `config/settings/base.py`) :
- `CORS_ALLOW_ALL_ORIGINS = False` (liste blanche stricte obligatoire) ;
- `CORS_ALLOW_CREDENTIALS = True` ;
- En-têtes CORS autorisés (`CORS_ALLOW_HEADERS`) : en-têtes par défaut de `django-cors-headers` + `x-csrftoken`, `content-type`, `authorization`.

### 2.2 Règle critique en local : `localhost` vs `127.0.0.1` (`SameSite=Lax`)
En développement (`config.settings.dev`), les cookies `sessionid`, `csrftoken` et `sikaid_preauth` sont configurés en **host-only** (`SESSION_COOKIE_DOMAIN = None`, `CSRF_COOKIE_DOMAIN = None`), `Secure = False`, `SameSite = "Lax"`.

> **Attention — piège navigateur classique** :
> Les navigateurs traitent `localhost` et `127.0.0.1` comme des **hôtes/origines distincts**.
> - Si le Frontend tourne sur `http://localhost:3000` et appelle `http://127.0.0.1:8000` (ou inversement), les cookies `SameSite=Lax` et le contrôle CSRF `Origin`/`Referer` peuvent être bloqués ou non envoyés !
> - **Règle impérative** : utiliser **uniformément `localhost`** des deux côtés (`http://localhost:3000` -> `http://localhost:8000`), ou uniformément `127.0.0.1` des deux côtés, en alignant strictement `CORS_ALLOWED_ORIGINS`, `CSRF_TRUSTED_ORIGINS` et `DJANGO_ALLOWED_HOSTS`.

### 2.3 Déploiement en production (`*.sikaid.com`)
En production (`config.settings.prod`) :
- Tous les échanges passent obligatoirement en **HTTPS** (`SESSION_COOKIE_SECURE = True`, `CSRF_COOKIE_SECURE = True`, `SECURE_SSL_REDIRECT = True`, HSTS `31536000 s`).
- Renseigner dans les variables d'environnement de production :
  - `CORS_ALLOWED_ORIGINS=https://app.sikaid.com,https://admin.sikaid.com` *(ajouter `https://sikaid.com` uniquement si la vitrine effectue un appel direct)* ;
  - `CSRF_TRUSTED_ORIGINS=https://app.sikaid.com,https://admin.sikaid.com`.
- Les sous-domaines `app.sikaid.com` -> `api.sikaid.com` et `admin.sikaid.com` -> `api.sikaid.com` partagent le même domaine enregistrable (`sikaid.com`, donc **same-site** pour `SameSite=Lax`). Les cookies restent portés par `api.sikaid.com` en host-only (`SESSION_COOKIE_DOMAIN = None` par défaut) et sont envoyés automatiquement dès lors que le client active les credentials.

---

## 3. Configuration obligatoire du client HTTP (`fetch` / Axios)

Pour les **Sites 1 (`app.sikaid.com`) et 2 (`admin.sikaid.com`)**, toutes les requêtes vers l'API doivent impérativement transmettre les cookies :

### Avec `fetch` natif
```ts
const response = await fetch(`${API_BASE_URL}/api/v1/...`, {
  method: "POST",
  credentials: "include", // OBLIGATOIRE pour sessionid, csrftoken et sikaid_preauth
  headers: {
    "Content-Type": "application/json",
    "X-CSRFToken": csrfToken, // OBLIGATOIRE sur POST / PATCH / DELETE
  },
  body: JSON.stringify(payload),
});
```

### Avec `axios`
```ts
export const apiClient = axios.create({
  baseURL: import.meta.env.VITE_API_BASE_URL, // ex. http://localhost:8000
  withCredentials: true, // OBLIGATOIRE
});
```

> **Règle d'URL absolue (sans slash final)** :
> Toutes les routes `/api/v1/...` sont définies **sans slash final** (`GET /api/v1/auth/csrf`, `POST /api/v1/auth/login`, `GET /api/v1/companies/{company_id}/dashboard/summary`, etc.). Django conservant `APPEND_SLASH=True`, n'ajoutez **jamais** de `/` final sur `/api/v1/...` (une redirection `301` sur `POST`/`PATCH`/`DELETE` fait perdre le corps ou échoue).

---

## 4. Génération des types TypeScript depuis OpenAPI

Le schéma OpenAPI 3.0 est validé avec **0 warning et 0 error** (`drf-spectacular`).

1. En développement local (`OPENAPI_DOCS_ENABLED=true`), démarrer le backend puis générer les types TypeScript :
   ```bash
   npx openapi-typescript http://localhost:8000/api/schema/ -o src/types/sikaid-api.d.ts
   ```
   *(Les interfaces interactives locales sont disponibles sur `http://localhost:8000/api/docs/` et `http://localhost:8000/api/redoc/`.)*

2. **Attention en production** :
   - Par défaut en production (`config.settings.prod`), `OPENAPI_DOCS_ENABLED=false` → `/api/schema/`, `/api/docs/` et `/api/redoc/` retournent **`404`**.
   - Si `OPENAPI_DOCS_ENABLED=true` est activé ponctuellement en staging/prod, l'accès exige une session **staff interne active avec MFA vérifiée** (`IsActiveInternalStaffForDocs`).
   - En CI Frontend, générer ou exporter le schéma statique depuis le backend via :
     ```bash
     python manage.py spectacular --validate --fail-on-warn --file schema.yaml
     npx openapi-typescript schema.yaml -o src/types/sikaid-api.d.ts
     ```

---

## 5. Sommaire des guides d'intégration

1. [**01 — Authentification, Sessions, CSRF et MFA TOTP**](./01-auth-sessions-csrf-mfa.md) : cookies exacts, flux CSRF, cycle de vie de session (8 h / 30 min / 60 s), diagramme et machine à états Auth + MFA.
2. [**02 — Site 1 : Portail Client (`app.sikaid.com`)**](./02-client-portal-app.md) : onboarding, invitations, statuts d'entreprise, sélecteur `company_id`, matrice RBAC UI complète et spécification écran par écran.
3. [**03 — Site 2 : Back-Office Interne (`admin.sikaid.com`)**](./03-internal-backoffice-admin.md) : séparation stricte, MFA obligatoire, matrice RBAC des 3 rôles internes et tous les écrans `/api/v1/internal/...` (Phases 2, 9 et 10).
4. [**04 — Site 3 : Vitrine / Doc B2B (`sikaid.com`) & Conventions transverses**](./04-public-site-and-conventions.md) : périmètre strict de la documentation publique B2B (`Api-Key`, uploads, signature webhook HMAC-SHA256) et contrats transverses HTTP/erreurs/pagination/dates UTC.
