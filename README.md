# SikaID — Backend API (Phases 1 & 2)

Plateforme B2B de vérification KYC par extraction documentaire et comparaison de données déclarées.

## Documentation de référence
- `Cahier_des_charges_SikaID_Backend_v2_2.pdf` : spécifications fonctionnelles et techniques.
- `AGENTS.md` : règles impératives de développement, style de code et Git.
- `SIKAID_PROJECT_BRIEF.md` : vision, périmètre et MVP.
- `ARCHITECTURE_AND_API.md` : architecture globale, pipeline et API.
- `DEVELOPMENT_ROADMAP.md` : phases de réalisation.
- `GIT_WORKFLOW.md` : branches, commits, push et Pull Requests.
- `docs/phase-2/technical-design.md` : design technique détaillé Phase 2 (V3.11).
- `docs/phase-2/deviations-from-v3.11.md` : écarts factuels par rapport à la V3.11 et dette connue.
- `docs/phase-6/webhooks.md` : guide d'intégration et de sécurité des webhooks (HMAC-SHA256, anti-rejeu 5 min, anti-SSRF, retries/backoff, surfaces Dashboard et B2B).
- `docs/phase-7/usage-records.md` : consommation `UsageRecord` immuable, idempotence atomique, `billing_status` neutre, agrégations UTC `[from, to)` et surfaces Dashboard/B2B.
- `docs/phase-8/dashboard-api.md` : API lecture seule du Dashboard client (6 routes sans slash final, RBAC strict avec Viewer 403 et Analyst sans export, activité filtrée, exports CSV/JSON bornés anti-injection, OpenAPI et Postman).
- `docs/phase-9/billing.md` : facturation B2B (plans historisés XOF, `Decimal` `ROUND_HALF_UP`, paliers progressifs, exclusion `sandbox`/simulé, factures figées `SIK-YYYY-NNNNNN`, règlements manuels append-only anti-trop-perçu, APIs client/interne, OpenAPI et Postman).
- `docs/phase-10/internal-admin.md` : administration interne et support multi-tenant (12 routes `/api/v1/internal/...` sans doublon avec les Phases 2 et 9, matrice RBAC des 3 rôles internes, immutabilité `InternalSupportNote` ORM/PG/`sikaid_app`, replay webhook contrôlé sous verrou, garanties zéro PII/secret, OpenAPI et Postman).
- `docs/frontend/README.md` : documentation complète d'intégration Frontend structurée autour des 3 sites web (`app.sikaid.com`, `admin.sikaid.com`, `sikaid.com`), authentification/cookies/CSRF/MFA, matrices RBAC UI, écrans détaillés et conventions transverses.
- `docker/postgres/README.md` : procédure complète de provisionnement des rôles PostgreSQL 16.

---

## État d'avancement — Phase 2

La Phase 2 implémente les fondations d'identité, d'isolation multi-tenant, de sécurité et de traçabilité :
- **Authentification & sessions** : modèle `users.User` (UUID, sans `username`, email normalisé en minuscules), Argon2id, sessions JSON-only (expiration absolue 8 h, inactivité 30 min, throttling 60 s, liste blanche de rafraîchissement d'inactivité), protection CSRF, inscription, vérification email et réinitialisation de mot de passe.
- **MFA TOTP obligatoire** : enrôlement/confirmation/vérification/désactivation TOTP chiffré Fernet, codes de récupération, challenges pré-authentification Redis (`/2`) à usage unique (`ConsumedMFAChallenge` anti-rejeu), politique de verrouillage (5 échecs → 15 min) et détection dynamique des comptes à MFA obligatoire (`Owner`, `Admin`, personnel interne actif).
- **Multi-tenant & RBAC entreprise** : onboarding d'entreprise (`pending_validation` → `sandbox` → `active` → `suspended`/`closed`), 4 rôles système protégés par entreprise (`owner`, `admin`, `analyst`, `viewer`), rôles personnalisés avec non-escalade stricte, invitations (jeton SHA-256, réactivation en place d'un `Membership` retiré), gestion d'équipe, transfert de propriété atomique, fermeture d'entreprise et 5 clés étrangères composites PostgreSQL.
- **RBAC interne & *break-glass*** : surface `/api/v1/internal/...` strictement disjointe du tenant, cycle de vie du staff interne avec protection du dernier `internal_super_admin`, validation d'onboarding/production et transitions de statut d'entreprise, commandes CLI `bootstrap_internal_super_admin` et `recover_internal_super_admin`.
- **Clés API B2B** : préfixes `sk_test_*` / `sk_live_*`, hash HMAC-SHA256 avec rotation de `pepper_version`, quota par défaut de `3` clés actives principales par environnement (`API_KEY_MAX_ACTIVE_PER_ENV`, hors clés en grâce après rotation), expiration obligatoire bornée (90 j sandbox / 365 j live), rotation avec période de grâce (`0` à `168` h), révocation d'urgence par `Owner` en `suspended`, authentification DRF `Authorization: Api-Key <secret>` sans session/cookie/CSRF et permissions par scope (`HasAPIKeyScope`).
- **Audit append-only** : `AuditLog` sans FK cross-app, filtrage récursif des métadonnées sensibles, triggers PostgreSQL bloquant `UPDATE`, `DELETE` et `TRUNCATE`, et séparation stricte des rôles PostgreSQL (`sikaid_migrator`, `sikaid_app`).

---

## Démarrage local (Docker Compose — développement uniquement)

### Prérequis
- **Docker Desktop** (PostgreSQL 16, Redis 7, Django 5.2, Celery 5.5).
- **Python 3.12** (optionnel sur l'hôte si vous exécutez tout dans les conteneurs).

PostgreSQL et Redis restent strictement sur le réseau interne Docker (`sikaid_internal`) et ne sont pas exposés publiquement. Seule l'API Django est liée sur `127.0.0.1:8000`.

### 1. Préparer `.env`
Copier `.env.example` vers `.env` et renseigner des valeurs locales sûres (**ne jamais committer `.env`**) :
```powershell
Copy-Item .env.example .env
```

### 2. Démarrer la stack
```powershell
docker compose up -d --build
```

### 3. Provisionner les rôles PostgreSQL 16
Les rôles dédiés sont provisionnés de manière idempotente par `docker/postgres/init/01-provision-roles.sh` (détails dans `docker/postgres/README.md`) :
- `sikaid_migrator` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`) : exécute les migrations.
- `sikaid_app` (`NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`) : runtime applicatif à privilèges moindres (`USAGE` sur `public`, `SELECT` sur `django_migrations`, `SELECT, INSERT` uniquement sur `audit_logs_auditlog`).
- `sikaid_test` (`NOSUPERUSER CREATEDB NOCREATEROLE NOINHERIT`, avec `sikaid.allow_audit_truncate = 'on'` et configuration `template1`) : **uniquement** lorsque `SIKAID_PROVISION_TEST_ROLE=true` en dev/CI (jamais en staging ni en production).

Sur un volume neuf, le script s'exécute automatiquement si les variables `SIKAID_*` correspondantes sont définies. Pour le (re)jouer manuellement sur un volume existant :
```powershell
docker compose exec -T db sh /docker-entrypoint-initdb.d/01-provision-roles.sh
```

### 4. Appliquer les migrations
Exécuter les migrations (idéalement avec le rôle `sikaid_migrator`) puis vérifier qu'aucune migration ne manque :
```powershell
docker compose exec -T web python manage.py migrate
docker compose exec -T web python manage.py makemigrations --check --dry-run
```

---

## Tests et vérifications qualité

**PostgreSQL 16 est obligatoire pour les tests** (aucun fallback SQLite) : la suite vérifie des contraintes `CHECK` PostgreSQL, 5 clés étrangères composites SQL, des triggers `BEFORE UPDATE/DELETE/TRUNCATE`, la concurrence réelle (`transaction=True`, `SELECT FOR UPDATE`, `ON CONFLICT`) et les privilèges réels du rôle `sikaid_app` via une seconde connexion `psycopg`.

### Lancer la suite complète `pytest` dans le conteneur
Les tests s'exécutent sous `config.settings.test` avec `DATABASE_URL` pointant sur le rôle `sikaid_test` et `TEST_APP_DATABASE_URL` pointant sur `sikaid_app` :
```powershell
docker compose exec -T `
  -e DJANGO_SETTINGS_MODULE=config.settings.test `
  -e DATABASE_URL="postgres://sikaid_test:<SIKAID_TEST_PASSWORD>@db:5432/sikaid" `
  -e TEST_APP_DATABASE_URL="postgres://sikaid_app:<SIKAID_APP_PASSWORD>@db:5432/sikaid" `
  web pytest
```

### Vérifications statiques et déploiement
```powershell
# Lint / PEP 8
docker compose exec -T web ruff check .

# Vérifications Django standard et migrations
docker compose exec -T web python manage.py check
docker compose exec -T web python manage.py makemigrations --check --dry-run

# Vérification de déploiement (config.settings.prod avec variables de production en session)
docker compose exec -T -e DJANGO_SETTINGS_MODULE=config.settings.prod web python manage.py check --deploy
```

---

## Commandes CLI d'administration interne (`bootstrap` et `recover`)

Ces opérations sont **strictement réservées à la CLI** (aucun endpoint HTTP). Elles n'acceptent jamais d'option `--password` sur la ligne de commande : le mot de passe est saisi de manière interactive (`getpass`), via `--password-stdin`, ou via le nom d'une variable d'environnement avec `--password-env`.

### 1. Bootstrap initial (`bootstrap_internal_super_admin`, one-shot)
Crée le premier compte `internal_super_admin` (hash Argon2id, MFA obligatoire dès la première connexion) puis verrouille définitivement la commande :
```powershell
# Saisie interactive sécurisée (getpass)
docker compose exec web python manage.py bootstrap_internal_super_admin --email <admin-email>

# Alternatives non interactives (sans mot de passe dans les arguments CLI)
# --password-stdin
# --password-env <ENV_VAR_NAME>
```

### 2. Récupération *break-glass* (`recover_internal_super_admin`)
Exige explicitement `SIKAID_BREAK_GLASS_ENABLED=true` (de manière éphémère), `--incident-ref`, `--reason`, et qu'un bootstrap initial ait déjà eu lieu. Toute exécution est journalisée dans `AuditLog`.

- **Mode `reset-mfa`** (réinitialise le MFA, invalide les codes de récupération, fait tourner `session_nonce` et force un nouvel enrôlement MFA au prochain login) :
```powershell
docker compose exec -e SIKAID_BREAK_GLASS_ENABLED=true web python manage.py recover_internal_super_admin `
  --mode reset-mfa `
  --email <admin-email> `
  --incident-ref <INCIDENT_REF> `
  --reason "<REASON>"
```

- **Mode `replace-admin`** (crée un remplaçant `internal_super_admin` avec saisie sécurisée du mot de passe, révoque optionnellement `--revoke-email` et désactive optionnellement l'ancien compte via `--deactivate-old`) :
```powershell
docker compose exec -e SIKAID_BREAK_GLASS_ENABLED=true web python manage.py recover_internal_super_admin `
  --mode replace-admin `
  --new-email <new-admin-email> `
  --revoke-email <old-admin-email> `
  --incident-ref <INCIDENT_REF> `
  --reason "<REASON>"
```
Options d'entrée du mot de passe en mode `replace-admin` : `getpass` par défaut, `--password-stdin`, ou `--password-env <ENV_VAR_NAME>`.

---

## Variables d'environnement requises (noms uniquement)

Les valeurs réelles ne doivent jamais être committées dans Git. Voir `.env.example` pour le modèle local.

- **Django & sécurité** : `DJANGO_SETTINGS_MODULE`, `DJANGO_SECRET_KEY`, `DJANGO_SECRET_KEY_FALLBACKS`, `DJANGO_ALLOWED_HOSTS`, `DJANGO_LOG_LEVEL`, `SIKAID_API_VERSION`, `CORS_ALLOWED_ORIGINS`, `CSRF_TRUSTED_ORIGINS`, `DJANGO_SECURE_SSL_REDIRECT`, `DJANGO_SECURE_HSTS_SECONDS`.
- **Base de données & rôles PostgreSQL** : `POSTGRES_DB`, `POSTGRES_USER`, `POSTGRES_PASSWORD`, `POSTGRES_HOST`, `POSTGRES_PORT`, `DATABASE_URL`, `DB_CONN_MAX_AGE`, `SIKAID_PROVISION_TEST_ROLE`, `SIKAID_MIGRATOR_PASSWORD`, `SIKAID_APP_PASSWORD`, `SIKAID_TEST_PASSWORD`, `TEST_APP_DATABASE_URL`.
- **Redis & Celery** : `CELERY_BROKER_URL`, `CELERY_RESULT_BACKEND`, `PREAUTH_REDIS_URL`, `CELERY_TASK_TIME_LIMIT`.
- **Cryptographie MFA & Clés API** : `MFA_ENCRYPTION_KEY`, `API_KEY_ACTIVE_PEPPER_VERSION`, `API_KEY_PEPPERS`, `API_KEY_MAX_ACTIVE_PER_ENV`.
- **Emails & stockage** : `EMAIL_BACKEND`, `DEFAULT_FROM_EMAIL`, `PRIVATE_STORAGE_ROOT`.
- **Procédure *break-glass* (éphémère uniquement)** : `SIKAID_BREAK_GLASS_ENABLED`.

---

## Endpoints disponibles (Phase 2)

### Santé et documentation OpenAPI
- `GET /api/v1/health`
- `GET /api/schema/`
- `GET /api/docs/`
- `GET /api/redoc/`

### Authentification, sessions et MFA (`/api/v1/auth/...`)
- `GET /api/v1/auth/csrf`
- `POST /api/v1/auth/register`
- `POST /api/v1/auth/verify-email`
- `POST /api/v1/auth/password-reset/request`
- `POST /api/v1/auth/password-reset/confirm`
- `POST /api/v1/auth/login`
- `POST /api/v1/auth/logout`
- `POST /api/v1/auth/mfa/enroll`
- `POST /api/v1/auth/mfa/confirm`
- `POST /api/v1/auth/mfa/verify`
- `POST /api/v1/auth/mfa/disable`

### Onboarding et acceptation d'invitations
- `POST /api/v1/onboarding/applications`
- `POST /api/v1/invitations/accept`

### Surface Tenant Dashboard (`/api/v1/companies/{company_id}/...`)
- `GET /api/v1/companies/{company_id}`
- `GET, POST /api/v1/companies/{company_id}/invitations`
- `POST /api/v1/companies/{company_id}/invitations/{invitation_id}/revoke`
- `GET /api/v1/companies/{company_id}/members`
- `PATCH /api/v1/companies/{company_id}/members/{membership_id}/role`
- `DELETE /api/v1/companies/{company_id}/members/{membership_id}`
- `GET, POST /api/v1/companies/{company_id}/roles`
- `PATCH, DELETE /api/v1/companies/{company_id}/roles/{role_id}`
- `POST /api/v1/companies/{company_id}/transfer-ownership`
- `POST /api/v1/companies/{company_id}/close`
- `GET, POST /api/v1/companies/{company_id}/api-keys`
- `POST /api/v1/companies/{company_id}/api-keys/{api_key_id}/rotate`
- `POST /api/v1/companies/{company_id}/api-keys/{api_key_id}/revoke`

### Surface Administration Interne SikaID (`/api/v1/internal/...`)
- `GET /api/v1/internal/staff`
- `POST /api/v1/internal/staff/assign`
- `POST /api/v1/internal/staff/{user_id}/change-role`
- `POST /api/v1/internal/staff/{user_id}/suspend`
- `POST /api/v1/internal/staff/{user_id}/reactivate`
- `POST /api/v1/internal/staff/{user_id}/revoke`
- `GET /api/v1/internal/companies`
- `GET /api/v1/internal/companies/{company_id}`
- `POST /api/v1/internal/companies/{company_id}/suspend`
- `POST /api/v1/internal/companies/{company_id}/reactivate`
- `POST /api/v1/internal/companies/{company_id}/close`
- `POST /api/v1/internal/applications/{application_id}/approve-onboarding`
- `POST /api/v1/internal/applications/{application_id}/reject-onboarding`
- `POST /api/v1/internal/applications/{application_id}/approve-production`
- `POST /api/v1/internal/applications/{application_id}/reject-production`

### Surface API B2B par clé API (`Authorization: Api-Key <secret>`)
- `GET /api/v1/api-keys/me` *(scope requis : `api_key:whoami`)*
