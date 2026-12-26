# 03 — Site 2 : Back-Office Interne SikaID (`admin.sikaid.com`)

Ce document spécifie l'intégration du **Back-Office Interne SikaID (`admin.sikaid.com`)**, réservé exclusivement au personnel interne de SikaID sur le préfixe `/api/v1/internal/...`.

---

## 1. Séparation stricte et prérequis de sécurité

1. **Application web dédiée** : `admin.sikaid.com` doit être compilé et déployé indépendamment de `app.sikaid.com` et de `sikaid.com`. Aucune route `/api/v1/internal/...` ne doit figurer dans le code source des sites publics ou client.
2. **Authentification & MFA strictement obligatoires** :
   - Connexion via `/api/v1/auth/csrf` -> `/api/v1/auth/login` -> `/api/v1/auth/mfa/enroll` + `/mfa/confirm` (ou `/api/v1/auth/mfa/verify`).
   - Toutes les routes `/api/v1/internal/...` exigent `SessionAuthentication` + `RequireMFAIfMandatory` + `HasInternalPermission`.
   - Un compte client (même `Owner` avec MFA active) ou un membre interne dont l'affectation est `suspended`/`revoked`, ou dont `mfa_verified_at` manque en session, reçoit systématiquement **`403`** (`INTERNAL_ACCESS_DENIED` ou `MFA_REQUIRED`).
   - Si l'utilisateur connecté sur `admin.sikaid.com` reçoit `403 INTERNAL_ACCESS_DENIED` sur `/api/v1/internal/overview`, afficher un écran d'accès refusé avec bouton de déconnexion (`POST /api/v1/auth/logout`).
3. **Toutes les routes sont sans slash final**, exigent `X-CSRFToken` sur chaque `POST` et retournent `Cache-Control: no-store`, `Pragma: no-cache` (et `X-Content-Type-Options: nosniff` sur Phase 9 et Phase 10).

---

## 2. Matrice RBAC UI complète des 3 rôles internes

Le backend définit **3 rôles internes protégés** et **11 permissions internes** (`apps/companies/services/seed.py`) :

| Écran / Action UI | Permission(s) requise(s) | `internal_super_admin` (11/11) | `internal_compliance_reviewer` (5/11) | `internal_support` (5/11) |
|---|---|---|---|---|
| **Vue d'ensemble plateforme** (`GET .../overview`) | `internal.overview.read` | Oui | Oui | Oui |
| **Liste & fiche entreprises** (`GET .../companies*`) | `internal.companies.read` | Oui | Oui | Oui |
| **Liste & détail dossiers KYB** (`GET .../applications*`) | `internal.companies.read` | Oui | Oui | Oui |
| **Approuver / refuser onboarding** (`POST .../approve-onboarding`, `reject-onboarding`) | `internal.companies.validate_onboarding` | Oui | Oui | Non (masquer) |
| **Approuver / refuser production** (`POST .../approve-production`, `reject-production`) | `internal.companies.approve_production` | Oui | Oui | Non (masquer) |
| **Suspendre / réactiver / fermer une entreprise** | `internal.companies.manage_status` | **Oui (exclusif)** | Non (masquer) | Non (masquer) |
| **Gestion du staff interne** (`GET/POST .../staff*`) | `internal.staff.manage` | **Oui (exclusif)** | Non (masquer) | Non (masquer) |
| **Audit global plateforme** (`GET .../audit-logs`) | `internal.audit.read` | Oui | Oui | Oui |
| **Support — Fiche consolidée, notes (lecture), diagnostics** | `internal.support.read` | Oui | **Non (`403`)** | Oui |
| **Support — Créer note & replay webhook** | `internal.support.manage` | Oui | **Non (`403`)** | Oui |
| **Facturation interne — Lecture plans/tarifs/assignations/factures** | `internal.billing.read` | **Oui (exclusif)** | **Non (`403`)** | **Non (`403`)** |
| **Facturation interne — Créer plans/tarifs/brouillons, émettre, annuler, paiements** | `internal.billing.manage` | **Oui (exclusif)** | **Non (`403`)** | **Non (`403`)** |

### Bootstrap SPA (`F5`) via `GET /api/v1/internal/me`
Au chargement initial ou après un rechargement navigateur (`F5`), `admin.sikaid.com` appelle **`GET /api/v1/internal/me`** (`SessionAuthentication` + `IsAuthenticated` + `RequireMFAIfMandatory` + membre actif du staff interne ; en-têtes `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`) :

```json
{
  "user": {
    "id": "11111111-2222-3333-4444-555555555555",
    "email": "staff@sikaid.tg"
  },
  "role": {
    "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
    "code": "internal_compliance_reviewer",
    "name": "Internal Compliance Reviewer"
  },
  "permissions": [
    "internal.audit.read",
    "internal.companies.approve_production",
    "internal.companies.read",
    "internal.companies.validate_onboarding",
    "internal.overview.read"
  ]
}
```

- L'UI pilote directement ses onglets de navigation à partir de `permissions[]` (`internal.*`).
- Tout utilisateur non authentifié, tout compte tenant (même `Owner` avec MFA), tout membre interne `suspended`/`revoked` ou tout membre interne sans MFA vérifiée reçoit **`403`** (`INTERNAL_ACCESS_DENIED` ou `MFA_REQUIRED`).

---

## 3. Spécification des écrans internes (Phases 2, 9 et 10)

### 3.1 Vue d'ensemble plateforme (`GET /api/v1/internal/overview`)
- **Permission** : `internal.overview.read` (3 rôles).
- **Query params** :
  - `from`, `to` : bornes UTC `[from, to)` (défaut : **30 derniers jours UTC**).
  - `granularity` : `"day"` (défaut, plafond **366 jours**) ou `"month"`.
- **Contenu retourné** (zéro PII) :
  - `period` (`{ from, to, granularity }`)
  - `companies` (`total`, `by_status`)
  - `applications` (`total`, `pending_review`, `by_status`, `by_type`)
  - `verifications` (`total`, `by_status`, `by_environment`)
  - `usage` (`total_units`, `by_environment`, `by_billing_status`, `timeline`)
  - `webhooks` (`active_endpoints`, `total_deliveries`, `by_status`)
  - `billing.by_currency` (ex. `"XOF"` : `invoices_total`, `by_status`, `overdue_count`, `invoiced_amount`, `collected_amount`, `outstanding_amount` — **montants en chaînes `Decimal`**).

### 3.2 Dossiers KYB (`applications` + décisions Phase 2)
- **Consultation paginée (`25` / max `100`)** (`internal.companies.read`) :
  - `GET /api/v1/internal/applications` (`?status=draft|submitted|under_review|changes_requested|approved|rejected`, `?application_type=onboarding|production`, `?company_id=<uuid>`, `?page=`, `?page_size=`).
  - `GET /api/v1/internal/applications/{application_id}` : détail complet (`legal_name`, `registration_number`, `tax_id`, `registered_address`, `business_sector`, `contact_email`, `contact_phone`, `rejection_reason`, `submitted_at`, `reviewed_at`, `company_status`).
- **Décisions Phase 2** (retournent `{ application, company }`) :
  - Onboarding (`internal.companies.validate_onboarding`) :
    - `POST /api/v1/internal/applications/{application_id}/approve-onboarding` *(sans corps, `request=None`)* → passe l'entreprise en `sandbox`.
    - `POST /api/v1/internal/applications/{application_id}/reject-onboarding` — Body : `{ "rejection_reason": "..." }` (max 1000 car.).
  - Production (`internal.companies.approve_production`) :
    - `POST /api/v1/internal/applications/{application_id}/approve-production` *(sans corps, `request=None`)* → passe l'entreprise en `active`.
    - `POST /api/v1/internal/applications/{application_id}/reject-production` — Body : `{ "rejection_reason": "..." }` (max 1000 car.).

### 3.3 Gestion des entreprises (`companies`)
- **Consultation** (`internal.companies.read`) :
  - `GET /api/v1/internal/companies` → retourne `{ "results": [...] }` (**liste non paginée** triée par `-created_at`).
  - `GET /api/v1/internal/companies/{company_id}` → profil entreprise + `applications[]`.
- **Actions de statut** (`internal.companies.manage_status`, réservé à `internal_super_admin`) :
  - `POST /api/v1/internal/companies/{company_id}/suspend` — Body : `{ "reason": "..." }` (max 500 car., obligatoire).
  - `POST /api/v1/internal/companies/{company_id}/reactivate` — Body : `{ "target_status": "sandbox" | "active", "reason"?: "..." }`.
  - `POST /api/v1/internal/companies/{company_id}/close` *(sans corps, `request=None`)* — fermeture irréversible (`closed_at`, révocation membres/invitations/clés API). Demander confirmation explicite dans l'UI.

### 3.4 Staff interne (`staff` — `internal_super_admin` uniquement)
- **Permission** : `internal.staff.manage`.
- **Routes** :
  - `GET /api/v1/internal/staff` → retourne `{ "results": [...] }` (**liste non paginée**).
  - `POST /api/v1/internal/staff/assign` — Body : `{ "user_id": UUID, "role_code"?: "internal_super_admin"|"internal_compliance_reviewer"|"internal_support", "role_id"?: UUID }` *(exactement un des deux entre `role_code` et `role_id`)*.
  - `POST /api/v1/internal/staff/{user_id}/change-role` — Body : `{ "role_code" | "role_id" }`.
  - `POST /api/v1/internal/staff/{user_id}/suspend` — Body : `{ "reason": "..." }` (obligatoire).
  - `POST /api/v1/internal/staff/{user_id}/reactivate` *(sans corps, `request=None`)*.
  - `POST /api/v1/internal/staff/{user_id}/revoke` — Body : `{ "reason": "..." }` (obligatoire).
- **Règles UX critiques** :
  - Désactiver les boutons d'action sur la propre ligne de l'administrateur connecté (`403 SELF_INTERNAL_MUTATION_FORBIDDEN`).
  - Prévoir l'affichage clair du blocage si on tente de modifier/suspendre/révoquer le dernier `internal_super_admin` actif (`409 LAST_INTERNAL_SUPER_ADMIN`).

### 3.5 Facturation interne (`billing` — `internal_super_admin` uniquement)
- **Permissions** : `internal.billing.read` (`GET`), `internal.billing.manage` (`POST`).
- **Plans, tarifs & assignations** :
  - `GET /api/v1/internal/billing/plans` *(retourne un tableau JSON `[...]`)* ; `POST` : `{ code, name, description?, currency? ("XOF"), tax_rate_percent? ("0.00"), bill_failed_requests? (false) }`.
  - `GET /api/v1/internal/billing/plans/{plan_id}/rates` *(retourne un tableau JSON `[...]`)* ; `POST` : `{ operation_type, document_type? ("national_id"), unit_price, tier_min? (1), tier_max? (null), effective_from, effective_to? }`.
  - `GET /api/v1/internal/billing/companies/{company_id}/assignments` *(retourne un tableau JSON `[...]`)* ; `POST` : `{ plan_id, effective_from, effective_to?, notes? }`.
- **Cycle de vie des factures** :
  - `GET /api/v1/internal/billing/invoices` (paginé **`25` / max `100`**, inclut les `draft` ; filtres : `company_id`, `status`, `from`, `to`).
  - `POST /api/v1/internal/billing/invoices/draft` — Body : `{ company_id, period_start, period_end }` (idempotent).
  - `GET /api/v1/internal/billing/invoices/{invoice_id}` *(inclut `draft`, `plan_snapshot`, `lines`, `payments`)*.
  - `POST /api/v1/internal/billing/invoices/{invoice_id}/issue` — Body : `{ due_days? (0..365, défaut 30), issued_at? }` → attribue `SIK-YYYY-NNNNNN` et fige la facture.
  - `POST /api/v1/internal/billing/invoices/{invoice_id}/payments` — Body : `{ amount, currency, method: "bank_transfer"|"mobile_money_manual"|"cheque"|"cash"|"other", reference, paid_at?, notes? }`. Bloqué en `400 INVOICE_OVERPAYMENT` si `amount > amount_due`.
  - `POST /api/v1/internal/billing/invoices/{invoice_id}/void` — Body : `{ reason }` (max 255 car.).
- **Règle UX Decimal** : conserver les montants sous forme de chaînes décimales (`"12500.00"`, `XOF`) sans conversion `float`.

### 3.6 Journal d'audit global (`GET /api/v1/internal/audit-logs`)
- **Permission** : `internal.audit.read` (3 rôles), paginé **`25` / max `100`**.
- **Filtres** : `company_id`, `action`, `outcome` (`success`|`failure`), `actor_type`, `actor_user_id`, `target_type`, `target_id`, `from`, `to` (UTC).
- **Confidentialité** : n'expose jamais `ip_address` ni `user_agent` ; `metadata` est assaini par le backend.

### 3.7 Support multi-tenant (`support/*` — `internal_super_admin` & `internal_support`)
**Strictly `403` pour `internal_compliance_reviewer`.** Pagination **`25` / max `100`**.

1. **Fiche entreprise consolidée (sans montants)** :
   - `GET /api/v1/internal/support/companies/{company_id}/overview` (`internal.support.read`).
   - Retourne `company`, `applications` (`total`, `by_status`, `latest`), `resources` (`active_memberships`, compteurs `api_keys` et `webhook_endpoints` sans aucun secret ni préfixe), `billing_summary` (`active_plan_code`, `invoice_counts_by_status`, `overdue_invoices_count` — **aucun montant**), et `recent_notes` (10 dernières notes).
2. **Notes support append-only** :
   - `GET /api/v1/internal/support/companies/{company_id}/notes` (`internal.support.read`, `?category=general|onboarding|verification|webhook|billing|incident`, paginé `25` / max `100`).
   - `POST /api/v1/internal/support/companies/{company_id}/notes` (`internal.support.manage`) :
     - Body : `{ "category"?: "...", "target_type"?: "...", "target_id"?: UUID|null, "body": "..." }` (`body` obligatoire `1..2000` car. ; si `target_id` fourni, `target_type` est obligatoire).
   - **Règle UX critique** : ces notes sont **strictement immuables (append-only ORM + triggers PostgreSQL)** et **invisibles des clients**. Ne proposer aucun bouton Modifier ni Supprimer, et avertir l'agent avant soumission qu'une note est définitive.
3. **Diagnostics vérifications & consommation (zéro CNI, zéro PII)** :
   - `GET /api/v1/internal/support/verifications` (`?company_id=`, `?environment=`, `?status=`, `?mode=`, `?from=`, `?to=`, paginé `25` / max `100`).
   - `GET /api/v1/internal/support/verifications/{verification_id}` : expose uniquement métadonnées techniques (`document_count`, `status`, `comparison_result`, `field_verdicts`, `error_code`, `processing_attempts`, `documents_purged_at`), **jamais** d'image, de `storage_key`, de `sha256` ni de données déclarées.
   - `GET /api/v1/internal/support/usage` (`?company_id=`, `?environment=`, `?billing_status=`, `?verification_status=`, `?operation_type=`, `?is_simulated=true|false`, `?from=`, `?to=`, paginé `25` / max `100`).
4. **Diagnostics & Replay Webhook contrôlé** :
   - `GET /api/v1/internal/support/webhook-deliveries` (`?company_id=`, `?environment=`, `?status=`, `?event_type=`, `?endpoint_id=`, `?from=`, `?to=`, paginé `25` / max `100`).
   - `GET /api/v1/internal/support/webhook-deliveries/{delivery_id}` *(URL nettoyée de toute query string/fragment/userinfo, zéro secret, zéro payload)*.
   - `POST /api/v1/internal/support/webhook-deliveries/{delivery_id}/replay` (`internal.support.manage`) :
     - Body : `{ "reason": "..." }` (obligatoire, `1..500` car. → `400 SUPPORT_REPLAY_REASON_REQUIRED` si vide).
     - **Préconditions UI (désactiver/griser le bouton sinon)** :
       - `delivery.status === "failed"` (sinon `409 WEBHOOK_DELIVERY_NOT_FAILED`) ;
       - `delivery.endpoint_is_active === true` et `delivery.endpoint_deleted === false` (sinon `409 WEBHOOK_ENDPOINT_INACTIVE`) ;
       - entreprise non `closed` (sinon `409 COMPANY_CLOSED`).
     - Après `200 OK`, la livraison repasse à `pending` avec `max_attempts = attempt_count + 1` et est ré-enfilée dans Celery.
