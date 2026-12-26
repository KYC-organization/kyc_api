# 02 — Site 1 : Portail Client (`app.sikaid.com`)

Ce document spécifie les parcours, règles RBAC et écrans du **Portail Client SikaID (`app.sikaid.com`)**. Toutes les routes sont **sans slash final**, exigent `credentials: "include"` (`sessionid`), `X-CSRFToken` sur toute mutation (`POST`, `PATCH`, `DELETE`) et retournent `Cache-Control: no-store`.

---

## 1. Parcours Onboarding et Acceptation d'invitation

### 1.1 Soumettre un dossier d'onboarding
- **Route** : `POST /api/v1/onboarding/applications` (`IsAuthenticated`, email vérifié requis sinon `403 EMAIL_NOT_VERIFIED`).
- **Payload JSON** :
  ```json
  {
    "company_name": "Acme Togo SARL",
    "country_code": "TG",
    "legal_name": "Acme Togo SARL",
    "registration_number": "TG-LOM-2026-B-0001",
    "tax_id": "NIF-12345678",
    "registered_address": "Boulevard du 13 Janvier, Lomé",
    "business_sector": "Fintech",
    "contact_email": "compliance@acme.example",
    "contact_phone": "+22890000000"
  }
  ```
  *(Champs obligatoires : `company_name`, `legal_name`, `registration_number` ; `country_code` vaut `"TG"` par défaut ; les autres champs sont optionnels.)*
- **Réponse `201 Created`** :
  ```json
  {
    "company_id": "11111111-2222-3333-4444-555555555555",
    "application_id": "66666666-7777-8888-9999-000000000000",
    "status": "pending_validation",
    "next_step": "mfa_enrollment_required",
    "mfa_challenge_started": true
  }
  ```
- **Gestion obligatoire de `next_step` côté UI** :
  - `"awaiting_validation"` : l'utilisateur avait déjà une session avec MFA vérifiée → rediriger vers la page d'attente de l'entreprise `/companies/{company_id}`.
  - `"mfa_enrollment_required"` (`mfa_challenge_started: true`) : la session précédente a été fermée et un cookie `sikaid_preauth` a été posé → rediriger immédiatement vers l'écran d'enrôlement TOTP (`/mfa/enroll` -> `/mfa/confirm`).
  - `"mfa_verification_required"` (`mfa_challenge_started: true`) : la MFA était activée en base mais absente de la session → rediriger vers `/mfa/verify`.
  - `"relogin_for_mfa_enrollment"` ou `"relogin_for_mfa_verification"` (`mfa_challenge_started: false`, repli si Redis pré-auth indisponible) : session fermée → rediriger vers `/login`.

### 1.2 Accepter une invitation d'équipe
- **Route** : `POST /api/v1/invitations/accept` (`IsAuthenticated`, email vérifié requis ; jeton valable **7 jours**).
- **Payload** : `{ "token": "<raw_token>" }`
- **Réponse `200 OK`** :
  ```json
  {
    "company_id": "...",
    "membership_id": "...",
    "role_id": "...",
    "role_code": "analyst",
    "reactivated": false,
    "session_invalidated": false,
    "mfa_enrollment_required": false
  }
  ```
- **Règle UX critique** : si `session_invalidated === true` (cas d'une invitation `owner` ou `admin` acceptée sans MFA vérifiée dans la session), le backend a fermé la session et supprimé `sessionid`. L'UI doit mémoriser `company_id` et rediriger l'utilisateur vers `/login` pour effectuer son enrôlement/vérification MFA (`mfa_enrollment_required` indique s'il devra enrôler un TOTP).
- **Erreurs courantes** : `400 INVALID_OR_EXPIRED_INVITATION`, `403 INVITATION_EMAIL_MISMATCH`, `409 MEMBER_ALREADY_EXISTS`, `403 COMPANY_CLOSED` / `403 COMPANY_PENDING_VALIDATION` / `403 COMPANY_SUSPENDED`.

---

## 2. Cycle de vie des statuts d'entreprise et comportement UI

| Statut `company.status` | Signification | Écrans/Actions autorisés dans le Portail Client | Codes d'erreur attendus si action interdite |
|---|---|---|---|
| `pending_validation` | Dossier d'onboarding en attente de validation par SikaID | **Owner uniquement** : `GET /api/v1/companies/{company_id}` et `POST /api/v1/companies/{company_id}/close`. **Afficher un écran d'attente dédié** et masquer tous les autres onglets (dashboard, clés API, webhooks, membres, billing). | `403 COMPANY_PENDING_VALIDATION` |
| `sandbox` | Entreprise validée en bac à sable | Accès complet aux onglets opérationnels en mode **`sandbox`** (dashboard, clés API `sandbox`, webhooks `sandbox`, équipe, rôles, usage, facturation en lecture). **Interdire côté UI la création de clés API ou webhooks `live`.** | `400 LIVE_API_KEY_FORBIDDEN_IN_SANDBOX`, `400 LIVE_WEBHOOK_FORBIDDEN_IN_SANDBOX` |
| `active` | Entreprise approuvée pour la production | Accès complet à toutes les fonctionnalités `sandbox` et `live` selon les permissions RBAC du membre. | — |
| `suspended` | Entreprise suspendue par SikaID | **Lecture seule** sur profil, dashboard, vérifications, usage, clés API, webhooks, membres, rôles, facturation. **Afficher un bandeau d'alerte persistant.** Seules mutations autorisées : pour l'**Owner uniquement**, **`POST .../api-keys/{api_key_id}/revoke`** (révocation d'urgence) et **`POST .../close`**. | `403 COMPANY_SUSPENDED` / `403 API_KEY_OPERATION_FORBIDDEN` |
| `closed` | Entreprise définitivement fermée | **Accès bloqué** (adhésions, invitations et clés API révoquées). Afficher un écran d'information « Entreprise fermée ». | `403 COMPANY_CLOSED` |

---

## 3. Bootstrap SPA (`F5`) et Sélecteur multi-entreprises (`company_id`)

Toutes les routes opérationnelles du portail sont scopées par `/api/v1/companies/{company_id}/...`.

Au chargement initial ou après un rechargement navigateur (`F5`), le Portail Client appelle **`GET /api/v1/auth/me`** (`SessionAuthentication` + `IsAuthenticated`, en-têtes `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`) :

```json
{
  "user": {
    "id": "11111111-2222-3333-4444-555555555555",
    "email": "user@acme.example",
    "is_email_verified": true,
    "mfa_enabled": true,
    "mfa_mandatory": true,
    "mfa_verified": true
  },
  "memberships": [
    {
      "company_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "company_name": "Acme Togo SARL",
      "company_status": "sandbox",
      "membership_id": "99999999-8888-7777-6666-555555555555",
      "role_code": "owner",
      "role_name": "Owner",
      "is_system_role": true,
      "permissions": [
        "api_keys.manage",
        "api_keys.read",
        "audit_logs.read",
        "billing.read",
        "company.close",
        "company.read",
        "dashboard.read"
      ]
    }
  ]
}
```

- **Sélecteur d'entreprise** : `memberships` contient toutes les entreprises non fermées (`status != "closed"`) dans lesquelles l'utilisateur possède une adhésion `active` (les adhésions `removed`/`suspended` et entreprises `closed` sont exclues ; les entreprises `pending_validation` ou `suspended` restent visibles pour afficher l'écran d'attente ou le bandeau lecture seule).
- **Pilotage RBAC UI** : chaque entrée fournit `role_code` (`null` pour un rôle personnalisé), `role_name`, `is_system_role` et la liste triée `permissions[]` pour masquer ou désactiver immédiatement les onglets/boutons non autorisés.
- **Cloisonnement strict** : `/api/v1/auth/me` n'expose jamais d'information de rôle interne SikaID (`is_internal_staff` ou permissions `internal.*`).
- **Détail entreprise** : pour lire `slug`, `country_code` et `closed_at` de l'entreprise sélectionnée, appeler **`GET /api/v1/companies/{company_id}`** (il n'existe pas d'endpoint séparé `GET /api/v1/companies`).

---

## 4. Matrice RBAC UI complète du Portail Client

Les 4 rôles système protégés (`owner`, `admin`, `analyst`, `viewer`) et les **rôles personnalisés** (`roles.manage`, créés sous règle stricte de non-escalade) déterminent la visibilité des onglets et boutons :

| Écran / Action UI | Permission requise | `owner` (20/20) | `admin` (16/20) | `analyst` (9/20) | `viewer` (2/20) |
|---|---|---|---|---|---|
| Profil entreprise (`GET .../companies/{id}`) | `company.read` | Oui | Oui | Oui | Oui |
| Annuaire membres & invitations (`GET .../members`, `GET .../invitations`) | `members.read` | Oui | Oui | Oui | Oui |
| Inviter / changer rôle / retirer un membre | `members.manage` *(+ `assign_admin` / `manage_owners` pour ces rôles)* | Oui | Oui *(sauf `admin`/`owner`)* | Non (masquer) | Non (masquer) |
| Lire les rôles (`GET .../roles`) | `roles.read` | Oui | Oui | Oui | **Non (`403`)** |
| Créer / modifier / supprimer un rôle personnalisé | `roles.manage` | Oui | Oui | Non (masquer) | Non (masquer) |
| Transférer la propriété / Fermer l'entreprise | `company.transfer_ownership` / `company.close` | **Oui (exclusif)** | Non (masquer) | Non (masquer) | Non (masquer) |
| Dashboard synthèse (`GET .../dashboard/summary`) | `dashboard.read` | Oui | Oui | Oui | **Non (`403`)** |
| Historique & détail vérifications (`GET .../dashboard/verifications*`) | `verifications.read` | Oui | Oui | Oui | **Non (`403`)** |
| Consommation (`GET .../usage/summary`, `GET .../usage/records`) | `usage.read` | Oui | Oui | Oui | **Non (`403`)** |
| **Exports CSV/JSON** (`GET .../dashboard/exports/*`) | `reports.export` | Oui | Oui | **Non (`403`)** | **Non (`403`)** |
| Lister / inspecter les clés API (`GET .../api-keys`) | `api_keys.read` | Oui | Oui | Oui | **Non (`403`)** |
| Créer / tourner / révoquer une clé API | `api_keys.manage` | Oui | Oui | Non (masquer) | **Non (`403`)** |
| Lister webhooks & livraisons (`GET .../webhooks*`) | `webhooks.read` | Oui | Oui | Oui | **Non (`403`)** |
| Créer / modifier / rotation secret / supprimer webhook | `webhooks.manage` | Oui | Oui | Non (masquer) | **Non (`403`)** |
| **Facturation** (`GET .../billing/plan`, `statement`, `invoices*`) | `billing.read` | Oui | Oui | **Non (`403`)** | **Non (`403`)** |
| Journal d'activité (`GET .../dashboard/activity`) | `audit_logs.read` | Oui | Oui | Oui | **Non (`403`)** |

> **Rôles personnalisés** : un rôle personnalisé peut combiner n'importe quel sous-ensemble des permissions détenues par son créateur (hors 4 permissions exclusives Owner si créé par un Admin). L'UI doit toujours évaluer les permissions (`permissions[]`) lorsque disponibles, et non pas supposer uniquement 4 libellés fixes.

---

## 5. Spécification écran par écran (Portail Client)

### 5.1 Dashboard Synthèse (`GET /api/v1/companies/{company_id}/dashboard/summary`)
- **Permission** : `dashboard.read`.
- **Query params optionnels** :
  - `from`, `to` : bornes UTC `[from, to)` (`YYYY-MM-DD` ou ISO-8601 avec fuseau). Défaut : **30 derniers jours UTC**.
  - `granularity` : `"day"` (défaut, plafond **366 jours**) ou `"month"`.
  - `environment` : `"sandbox"` ou `"live"`.
- **Champs retournés** : `timezone` (`"UTC"`), `granularity`, `period` (`{ from, to }`), `environment`, `verifications` (`totals`, `by_status`, `by_mode`, `by_document_type`, `by_comparison_result`, `timeseries`), `usage` (même structure que `usage/summary`), `resources` (`active_members`, `active_api_keys`, `active_webhook_endpoints`).

### 5.2 Consommation (`usage/summary` & `usage/records`)
- **Permission** : `usage.read`.
- **Synthèse** : `GET /api/v1/companies/{company_id}/usage/summary`
  - Filtres : `from`, `to`, `granularity` (`day`|`month`), `environment`, `verification_status` (`completed`|`failed`), `billing_status` (`pending_rule`|`counted`|`not_counted`), `operation_type` (`extraction`|`verification`), `document_type` (`national_id`), `comparison_result` (`match`|`mismatch`|`inconclusive`), `api_key_id`.
- **Historique paginé** : `GET /api/v1/companies/{company_id}/usage/records`
  - Pagination : `?page=1&page_size=20` (max `100`). Mêmes filtres métier (sans `granularity`).
  - **Zéro PII et zéro prix** dans la réponse (`units`, `billing_status`, `is_simulated`, horodatages UTC).

### 5.3 Vérifications (`dashboard/verifications` & détail)
- **Permission** : `verifications.read`.
- **Liste paginée (`20` / max `100`)** : `GET /api/v1/companies/{company_id}/dashboard/verifications`
  - Filtres : `from`, `to`, `environment`, `status` (`pending`|`processing`|`completed`|`failed`), `mode` (`extraction`|`verification`), `document_type`, `comparison_result`, `api_key_id`, `external_reference`, `page`, `page_size`.
- **Détail** : `GET /api/v1/companies/{company_id}/dashboard/verifications/{verification_id}`
  - Inclut `status`, `error_code`, `comparison_result`, `field_verdicts` (`{ status, reason, required }` sans aucune valeur extraite), `is_simulated`, `documents` (métadonnées sûres sans `storage_key`/`sha256` ni fichier image), `processing_attempts`, `documents_purged_at`, `created_at`, `expires_at`.
- **Règles UI obligatoires** :
  1. Toujours distinguer visuellement le **statut technique** (`status`: `pending`, `processing`, `completed`, `failed`) du **verdict de comparaison** (`comparison_result`: `match`, `mismatch`, `inconclusive`, ou `null` en mode `extraction` / avant `completed`).
  2. Afficher systématiquement la **mention légale** à côté des verdicts : *« `match` indique une concordance textuelle entre les données extraites et les données déclarées uniquement ; il ne garantit ni l'authenticité du document ni l'identité physique du porteur. »*
  3. Rappeler aux clients (infobulle / notice sur le filtre `external_reference`) de **ne jamais stocker de donnée personnelle** (nom, date de naissance, numéro CNI) dans `external_reference`.

### 5.4 Exports CSV / JSON (`dashboard/exports/verifications` & `dashboard/exports/usage`)
- **Permission** : `reports.export` (**Owner et Admin uniquement** — masquer le bouton d'export pour Analyst et Viewer).
- **Routes** :
  - `GET /api/v1/companies/{company_id}/dashboard/exports/verifications`
  - `GET /api/v1/companies/{company_id}/dashboard/exports/usage`
- **Paramètre de format impératif** : **`?export_format=csv`** (défaut) ou **`?export_format=json`**. **Ne jamais utiliser `?format=`** (conflit avec la négociation de contenu DRF).
- **Plafond strict** : **5 000 lignes maximum** par export. Au-delà, l'API retourne `400 Bad Request` (`EXPORT_LIMIT_EXCEEDED`) : inviter l'utilisateur à affiner la période `[from, to)` ou les filtres.
- **Téléchargement** : utiliser `fetch` avec `credentials: "include"` → `response.blob()`, lire le nom de fichier dans `Content-Disposition` et déclencher le téléchargement navigateur (ou lien direct sur le même schéma cookies).

### 5.5 Clés API B2B (`api-keys`)
- **Permissions** : `api_keys.read` (`GET`), `api_keys.manage` (`POST`, `rotate`, `revoke`).
- **Routes** :
  - `GET /api/v1/companies/{company_id}/api-keys` *(retourne un tableau JSON `[...]` non paginé)*
  - `POST /api/v1/companies/{company_id}/api-keys`
    - Body : `{ "name", "environment": "sandbox"|"live", "scopes": [...], "ttl_days"?: int, "expires_at"?: ISO8601 }` *(ne pas fournir `ttl_days` et `expires_at` simultanément → `400 CONFLICTING_EXPIRATION_PARAMETERS`)*.
    - Scopes valides : `api_key:whoami`, `verifications:create`, `verifications:read`, `webhooks:read`, `usage:read`.
    - TTL maximum : **`90` jours en `sandbox`**, **`365` jours en `live`**.
  - `POST /api/v1/companies/{company_id}/api-keys/{api_key_id}/rotate`
    - Body : `{ "grace_period_hours"?: 0..168 (défaut 24), "new_ttl_days"?: int, "new_expires_at"?: ISO8601 }`
  - `POST /api/v1/companies/{company_id}/api-keys/{api_key_id}/revoke` *(aucun corps, `request=None`)*
- **Règles UX critiques** :
  - **Affichage unique de `raw_key`** : à la création (`201`) et à la rotation (`201`), afficher une modale « copier maintenant » avec avertissement explicite que le secret complet (`sk_test_...` / `sk_live_...`) ne pourra **jamais** être réaffiché (seul `prefix` reste visible ensuite).
  - **Quota primaire `3/3` par environnement** : maximum **`3` clés actives principales** en `sandbox` et **`3`** en `live`. Au-delà → `409 API_KEY_LIMIT_EXCEEDED` : afficher un compteur `X / 3` par environnement.
  - **Plafond de grâce sur rotation** : la rotation avec `grace_period_hours > 0` est bloquée en `409 API_KEY_GRACE_LIMIT_EXCEEDED` s'il existe déjà **`3` clés actives en période de grâce** pour ce `(company, environment)`. **`grace_period_hours = 0`** (rotation d'urgence) reste toujours autorisé.
  - **Mode `suspended`** : pour l'Owner, laisser uniquement le bouton **Révoquer** actif et masquer Créer/Tourner.

### 5.6 Webhooks (`webhooks` & `webhooks/deliveries`)
- **Permissions** : `webhooks.read` (`GET`), `webhooks.manage` (`POST`, `PATCH`, `DELETE`, `rotate-secret`).
- **Routes** :
  - `GET /api/v1/companies/{company_id}/webhooks` (`?environment=`, `?include_deleted=true|false`, paginé `20` / max `100`)
  - `POST /api/v1/companies/{company_id}/webhooks` — Body : `{ "environment", "url", "description"?, "events": ["verification.completed", "verification.failed"] }`
  - `GET /api/v1/companies/{company_id}/webhooks/{webhook_id}`
  - `PATCH /api/v1/companies/{company_id}/webhooks/{webhook_id}` — Body : `{ "url"?, "description"?, "events"?, "is_active"? }` *(au moins 1 champ requis)*
  - `DELETE /api/v1/companies/{company_id}/webhooks/{webhook_id}` → `204 No Content` (**soft-delete** : l'endpoint devient inactif et marqué `deleted_at`, mais l'historique des livraisons est conservé et l'URL peut être recréée).
  - `POST /api/v1/companies/{company_id}/webhooks/{webhook_id}/rotate-secret` *(aucun corps)* → rotation **immédiate** sans période de grâce ; retourne `{ id, secret_prefix, signing_secret, rotated_at }`.
  - `GET /api/v1/companies/{company_id}/webhooks/deliveries` (`?environment=`, `?status=`, `?event_type=`, `?verification_id=`, `?endpoint_id=`, paginé `20` / max `100`)
  - `GET /api/v1/companies/{company_id}/webhooks/deliveries/{delivery_id}` *(inclut `payload` non-PII)*
- **Règles UX critiques** :
  - **`signing_secret` (`whsec_...`) affiché UNE SEULE FOIS** à la création (`201`) et à la rotation (`200`).
  - **Validation URL & SSRF** : en production, exiger `https://` sur le port `443` sans hôte privé/bouclage ni identifiants intégrés (`400 WEBHOOK_URL_FORBIDDEN` si rejeté).
  - **Quota** : max **`10` endpoints non supprimés** par `(company, environment)` (`409 WEBHOOK_LIMIT_EXCEEDED`).

### 5.7 Facturation Client (`billing`)
- **Permission** : `billing.read` (**Owner et Admin uniquement** — Analyst et Viewer reçoivent `403`).
- **Routes** :
  - `GET /api/v1/companies/{company_id}/billing/plan` → `{ company_id, assignment, plan, rates }`
  - `GET /api/v1/companies/{company_id}/billing/statement` (`?from=&to=`) → relevé estimatif UTC sans écriture en base (`sandbox` et `is_simulated=true` toujours exclus).
  - `GET /api/v1/companies/{company_id}/billing/invoices` (`?status=&from=&to=`, paginé **`25` / max `100`**).
  - `GET /api/v1/companies/{company_id}/billing/invoices/{invoice_id}` → détail avec `plan_snapshot`, `lines`, `payments`.
- **Règles UX critiques** :
  - **Devise et précision `Decimal`** : tous les montants (`unit_price`, `subtotal_amount`, `tax_amount`, `total_amount`, `amount_paid`, `amount_due`, `tax_rate_percent`) sont renvoyés en **chaînes décimales** (ex. `"15000.00"`) et en **`XOF`**. Ne pas effectuer de calculs flottants imprécis en JS : afficher/formater à partir de la chaîne ou avec une bibliothèque décimale.
  - **`is_overdue`** : afficher un badge « En retard » lorsque `is_overdue === true`.
  - **Brouillons strictement masqués** : les factures `draft` ne sont jamais exposées côté client (`404 INVOICE_NOT_FOUND` sur le détail, liste vide sur `?status=draft`). Les filtres statut UI côté client doivent proposer uniquement : `issued`, `partially_paid`, `paid`, `voided`.

### 5.8 Équipe, Rôles personnalisés et Gouvernance
- **Invitations** : `GET/POST /api/v1/companies/{company_id}/invitations` (`POST`: `{ email, role_id }`), `POST /api/v1/companies/{company_id}/invitations/{invitation_id}/revoke` *(sans corps)*. Les deux listes `GET .../invitations` et `GET .../members` retournent un tableau JSON `[...]` non paginé.
- **Membres** : `GET /api/v1/companies/{company_id}/members`, `PATCH .../members/{membership_id}/role` (`{ role_id }`), `DELETE .../members/{membership_id}` (`{ "reason"?: "..." }`, max 64 car.).
  - Si `target_session_invalidated === true` lors d'un passage vers `Owner`/`Admin`, informer l'acteur que le membre ciblé devra se reconnecter avec MFA.
- **Rôles** : `GET/POST /api/v1/companies/{company_id}/roles`, `PATCH/DELETE .../roles/{role_id}`.
  - Les rôles système (`is_protected === true`) ne peuvent ni être modifiés ni supprimés (`403 PROTECTED_ROLE`) : masquer les boutons Éditer/Supprimer sur ces lignes.
  - Un rôle utilisé par un membre ou une invitation retourne `409 ROLE_IN_USE` à la suppression.
- **Transfert de propriété** (`Owner` uniquement) : `POST /api/v1/companies/{company_id}/transfer-ownership` (`{ "target_membership_id", "downgrade_role_id"?: UUID }`). Demander confirmation explicite ; après succès, les permissions de l'ancien Owner sont réduites au nouveau rôle (`downgrade_role_id`).
- **Fermeture définitive** (`Owner` uniquement) : `POST /api/v1/companies/{company_id}/close` *(aucun corps)*. Exiger une double confirmation bloquante (irréversible : révoque toutes adhésions, invitations et clés API, retourne `closed_at`).

### 5.9 Activité récente (`dashboard/activity`)
- **Permission** : `audit_logs.read` (Owner, Admin, Analyst).
- **Route** : `GET /api/v1/companies/{company_id}/dashboard/activity` (paginé `20` / max `100`).
- **Filtres** : `from`, `to`, `action` (restreint aux actions tenant visibles), `outcome` (`success`|`failure`), `actor_type`, `target_type`, `target_id`.
- Aucune donnée réseau (`ip_address`, `user_agent`) ni action interne (`internal.*`) ou de facturation (`billing.*`) n'est exposée.
