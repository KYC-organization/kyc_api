# Phase 8 — API Dashboard client

## Objectif et périmètre

La Phase 8 expose l'API backend **en lecture seule** du Dashboard client SikaID sous `/api/v1/companies/{company_id}/dashboard/...`, destinée à une authentification par **session Django + CSRF + MFA obligatoire + RBAC tenant**.

Éléments volontairement **hors périmètre** de cette phase :
- interface frontend (web/mobile) ;
- facturation, tarification, prix unitaires, devises, taxes et factures (Phase 9) ;
- administration interne SikaID (Phase 10) ;
- périmètre `sikaid_ia` (géré séparément).

---

## Routes exposées (sans slash final)

Toutes les routes sont strictement en **lecture seule** (`GET` uniquement ; `POST`, `PATCH`, `PUT` et `DELETE` répondent `405 Method Not Allowed`).

| Méthode | Route | Permission tenant | Rôle fonctionnel |
|---|---|---|---|
| `GET` | `/api/v1/companies/{company_id}/dashboard/summary` | `dashboard.read` | Vue d'ensemble UTC : totaux/ventilations/série des vérifications, synthèse `UsageRecord` (réutilisée de `apps.usage`), compteurs de ressources actives (`active_members`, `active_api_keys`, `active_webhook_endpoints`). |
| `GET` | `/api/v1/companies/{company_id}/dashboard/verifications` | `verifications.read` | Historique paginé et filtrable des vérifications de l'entreprise. |
| `GET` | `/api/v1/companies/{company_id}/dashboard/verifications/{verification_id}` | `verifications.read` | Détail non sensible d'un dossier appartenant strictement à l'entreprise (`404 VERIFICATION_NOT_FOUND` hors tenant). |
| `GET` | `/api/v1/companies/{company_id}/dashboard/activity` | `audit_logs.read` | Activité récente paginée basée sur `AuditLog` (liste blanche stricte, hors staff interne et sans `ip_address`/`user_agent`). |
| `GET` | `/api/v1/companies/{company_id}/dashboard/exports/verifications` | `reports.export` | Export borné CSV/JSON des vérifications filtrées. |
| `GET` | `/api/v1/companies/{company_id}/dashboard/exports/usage` | `reports.export` | Export borné CSV/JSON des `UsageRecord` filtrés. |

### Filtres principaux

- **`summary`** : `from`, `to`, `environment` (`sandbox|live`), `granularity` (`day|month`, `day` par défaut).
- **`verifications`** : `from`, `to`, `environment`, `status` (`pending|processing|completed|failed`), `mode` (`extraction|verification`), `document_type`, `comparison_result` (`match|mismatch|inconclusive`), `api_key_id`, `external_reference`, `page`, `page_size` (max `100`).
- **`activity`** : `from`, `to`, `action` (uniquement parmi la liste blanche tenant), `outcome` (`success|failure|denied`), `actor_type` (`user|api_key|system`), `target_type`, `target_id`, `page`, `page_size` (max `100`).
- **`exports/verifications`** : `export_format` (`csv` par défaut ou `json`) + filtres de `verifications`.
- **`exports/usage`** : `export_format` (`csv` par défaut ou `json`), `from`, `to`, `environment`, `verification_status`, `billing_status`, `operation_type`, `document_type`, `comparison_result`, `api_key_id`.

> **Pourquoi `?export_format=csv|json` et jamais `?format=` ?**
> Django REST Framework intercepte le paramètre de requête `?format=` via `URL_FORMAT_OVERRIDE` pour sélectionner le renderer de réponse. Utiliser `?export_format=` évite toute collision avec la négociation de contenu DRF (`404`/`406`) et assure un rejet métier explicite `400 INVALID_EXPORT_FORMAT` pour toute valeur non supportée (ex. `?export_format=xml`).

---

## Matrice RBAC et isolation multi-tenant

| Profil / contexte | `summary` | `verifications` | `verifications/{id}` | `activity` | `exports/verifications` | `exports/usage` |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| **Owner** (MFA active) | `200` | `200` | `200` | `200` | `200` | `200` |
| **Admin** (MFA active) | `200` | `200` | `200` | `200` | `200` | `200` |
| **Admin** (sans MFA) | `403` | `403` | `403` | `403` | `403` | `403` |
| **Analyst** (MFA active) | `200` | `200` | `200` | `200` | **`403`** | **`403`** |
| **Viewer** | **`403`** | **`403`** | **`403`** | **`403`** | **`403`** | **`403`** |
| **Anonyme** | `403` | `403` | `403` | `403` | `403` | `403` |

### Statuts entreprise et cloisonnement tenant

- **Statuts autorisés en lecture** (`READ_COMPANY_STATUSES`) : `sandbox`, `active`, `suspended` → **`200`**.
- **Entreprise fermée (`closed`)** → **`403`**.
- **Autre `company_id`** (non membre ou membre d'une autre entreprise) → **`403 TENANT_ACCESS_DENIED`** (comportement standard de `HasTenantPermission`, inchangé).
- **`verification_id` appartenant à une autre entreprise** sous `/api/v1/companies/{company_a}/dashboard/verifications/{verif_company_b}` → **`404 VERIFICATION_NOT_FOUND`** (jamais `403`, afin de ne pas révéler l'existence du dossier).

---

## Règles temporelles UTC `[from, to)`

- Toutes les bornes sont normalisées en **UTC** et interprétées selon l'intervalle semi-ouvert **`[from, to)`** (`>= from` et `< to`).
- Une date seule (`YYYY-MM-DD`) correspond à `00:00:00+00:00` en UTC ; les horodatages ISO-8601 complets sont convertis en UTC.
- Si `from >= to` → `400 INVALID_DASHBOARD_PERIOD`.
- **Période par défaut** : **30 derniers jours UTC** pour `summary`, `exports/verifications` et `exports/usage` (optionnelle pour les listes paginées `verifications` et `activity`).
- **Plafond maximal de plage** : **366 jours UTC** (`400 DASHBOARD_RANGE_TOO_LARGE`) :
  - appliqué sur `summary` lorsque `granularity=day` ;
  - **toujours** appliqué sur `exports/verifications` et `exports/usage`, même lorsque `granularity=month`.

---

## Garanties de sécurité et confidentialité

### 1. Statut technique vs résultat de comparaison

- Le Dashboard distingue strictement le **statut technique** (`pending`, `processing`, `completed`, `failed`) et le **verdict de comparaison** (`match`, `mismatch`, `inconclusive`, ou `null` en mode `extraction` / avant `completed`).
- `match` signifie uniquement une **concordance textuelle** entre les données déclarées et l'extraction OCR ; il ne garantit ni l'authenticité du document ni l'identité du porteur.
- `is_simulated` indique si le traitement terminé provient du moteur simulé (`true`) ou d'un moteur OCR réel (`false`).

### 2. Zéro PII, zéro secret, zéro information tarifaire

- Aucune donnée personnelle extraite ou déclarée (`last_name`, `first_names`, `date_of_birth`, `document_number`, `mrz`, `declared_data`, `extracted_data`).
- `field_verdicts` n'expose que `{status, reason, required}` par champ, sans valeur extraite ni déclarée.
- Aucune image, `storage_key` ni `sha256` dans les réponses et exports (seules les métadonnées sûres `id`, `document_side`, `content_type`, `size_bytes`, `created_at` et `documents_purged_at` sont exposées).
- Aucun prix, montant, devise, taxe ou facture (`billing_status` reste neutre : `counted | not_counted | pending_rule`).

### 3. Vigilance client sur `external_reference`

`external_reference` est exposé dans l'historique, le détail et les exports afin de permettre la réconciliation métier côté client. **Le client ne doit jamais stocker de donnée personnelle (nom, prénom, date de naissance, numéro CNI, téléphone, email) dans `external_reference`.**

### 4. Activité récente (`AuditLog`)

- Liste blanche stricte `TENANT_VISIBLE_AUDIT_ACTIONS` : `company.*` (hors décisions d'onboarding/production internes), `membership.*`, `role.*`, `api_key.*` (hors `api_key.auth_failed`), `verification.*`, `webhook.*` et `dashboard.report_exported`.
- Exclusion stricte de `internal.*`, `auth.*`, `mfa.*` et `api_key.auth_failed` (filtrer explicitement une action hors liste blanche retourne `400 INVALID_ACTIVITY_ACTION`).
- **Exclusion du staff interne** : la requête exclut tout `actor_user_id` présent dans `InternalRoleAssignment` **quel que soit son statut** (`active`, `suspended` ou `revoked`), tout en préservant les événements `SYSTEM` et `API_KEY` où `actor_user_id` est `NULL`.
- `ip_address` et `user_agent` sont omis au niveau serializer, et `sanitize_activity_metadata` supprime récursivement toute clé réseau/personnelle/interne résiduelle (`ip_address`, `user_agent`, `remote_addr`, `email`, `raw_email`, `email_sha256`, `email_hash`, `incident_ref`, `internal_note`).

### 5. Exports CSV/JSON sûrs et traçables

- **Plafond strict de `5 000` lignes** : vérifié sans charger toute la table en mémoire via `queryset[:5001]`. Tout dépassement retourne `400 EXPORT_LIMIT_EXCEEDED`.
- **Protection anti-CSV-injection** : toute cellule texte commençant par `=`, `+`, `-`, `@`, `\t`, `\r` ou `\n` (y compris après espaces de tête) est préfixée par `'`.
- **Audit systématique** : chaque export réussi enregistre un `AuditLog` `dashboard.report_exported` avec métadonnées non sensibles (`dataset`, `export_format`, `row_count`, `period_from`, `period_to`, `filters`, `request_id`), sans jamais stocker le contenu exporté ni de PII.
- **Aucun faux succès d'audit** : un export rejeté en `400` (`INVALID_EXPORT_FORMAT`, filtre invalide, plage > 366 j, `EXPORT_LIMIT_EXCEEDED`) n'écrit jamais d'entrée `dashboard.report_exported`.

### 6. En-têtes HTTP de sécurité

Appliqués sur **toutes** les réponses Dashboard (succès JSON, erreurs `400`/`403`/`404`/`405` et exports CSV/JSON) :
- `Cache-Control: no-store`
- `Pragma: no-cache`
- `X-Content-Type-Options: nosniff`
- `Content-Disposition: attachment; filename="sikaid-<dataset>-<timestamp>.<ext>"` sur les exports.

---

## Validation OpenAPI et Postman

- Schéma OpenAPI (`drf-spectacular`) : les 6 routes sans slash final figurent dans `/api/schema/?format=json`. L'alias `VerificationLifecycleStatusEnum` a été ajouté à `SPECTACULAR_SETTINGS["ENUM_NAME_OVERRIDES"]` dans `config/settings/base.py` afin d'éviter la collision `Status316Enum` entre `VerificationDetail` et `DashboardVerificationDetail` (baseline inchangée : `0` nouveau warning, `0` nouvelle erreur).
- Collection Postman : dossier **`10. Dashboard client`** dans `docs/postman/sikaid.postman_collection.json` (12 requêtes incluant les 6 routes, les exports CSV/JSON et les cas d'erreur `400`/`405`, aucun slash final, aucun secret).
