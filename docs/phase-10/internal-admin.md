# Phase 10 — Administration interne & Support multi-tenant SikaID (Backend)

Ce document décrit l'architecture, le découpage sans doublon de la surface `/api/v1/internal/...`, la matrice RBAC des rôles internes, les garanties d'immutabilité PostgreSQL, le replay webhook contrôlé et les invariants de confidentialité de la **Phase 10 (`apps/internal_admin`)**.

> **Hors périmètre strict** : aucun frontend, aucune modification des routes Phase 2 (`apps/companies`) ni Phase 9 (`apps/billing`), et aucune modification du dépôt `sikaid_ia`.

---

## 1. Architecture de la surface `/api/v1/internal/...` et articulation Phase 2 / Phase 9

L'espace `/api/v1/internal/...` est monté dans `config/urls.py` par agrégation modulaire de trois applications distinctes, sans aucun chevauchement d'URL ni de nom de route :

| Module | Périmètre | Routes principales |
|---|---|---|
| `apps/companies/internal_urls.py` (**Phase 2**) | Cycle de vie staff interne, entreprises et décisions KYB | `/staff`, `/staff/assign`, `/staff/{user_id}/change-role\|suspend\|reactivate\|revoke`, `/companies`, `/companies/{company_id}`, `/companies/{company_id}/suspend\|reactivate\|close`, `/applications/{application_id}/approve-onboarding\|reject-onboarding\|approve-production\|reject-production` |
| `apps/billing/internal_urls.py` (**Phase 9**) | Plans tarifaires, tarifs historisés, assignations, factures (brouillons inclus) et paiements manuels | `/billing/plans`, `/billing/plans/{plan_id}/rates`, `/billing/companies/{company_id}/assignments`, `/billing/invoices`, `/billing/invoices/draft`, `/billing/invoices/{invoice_id}`, `/billing/invoices/{invoice_id}/issue\|void\|payments` |
| `apps/internal_admin/urls.py` (**Phase 10**) | Vue d'ensemble globale, consultation des dossiers, audit global et support multi-tenant | 12 chemins présentés au §2 ci-dessous |

### Cloisonnement strict avec le Dashboard client et l'API B2B
- Authentification exclusive par **`SessionAuthentication`** + **`RequireMFAIfMandatory`** + **`HasInternalPermission`**.
- Un utilisateur client (`owner` / `admin` / `analyst` / `viewer`), même avec MFA vérifiée, est systématiquement refusé en **`403`** sur `/api/v1/internal/...`.
- Une requête B2B portant `Authorization: Api-Key <secret>` sans cookie de session interne est refusée en **`403`** (`SessionAuthentication`).
- Aucune action `internal.*` (dont `internal.support_note_created` et `internal.support_webhook_replayed`) ni `billing.*` ne figure dans `TENANT_VISIBLE_AUDIT_ACTIONS` (`/api/v1/companies/{company_id}/dashboard/activity`).

---

## 2. Les 12 nouvelles routes, filtres UTC `[from, to)` et pagination

Toutes les routes sont **sans slash final** et acceptent par défaut `page=1`, `page_size=25` (plafond strict **`max_page_size=100`**).

| Méthode & Chemin | Permission requise | Rôle / Filtres |
|---|---|---|
| `GET /api/v1/internal/overview` | `internal.overview.read` | Agrégats globaux UTC (`companies`, `applications`, `verifications`, `usage` sandbox/live, `webhooks`, `billing` par devise en `Decimal` `ROUND_HALF_UP`). Filtres : `from`, `to` (défaut **30 j** UTC, borne `[from, to)`), `granularity=day\|month` (plafond **366 j** sur `day`). |
| `GET /api/v1/internal/applications` | `internal.companies.read` | Liste paginée des dossiers `CompanyApplication`. Filtres : `status`, `application_type`, `company_id`. |
| `GET /api/v1/internal/applications/{application_id}` | `internal.companies.read` | Détail complet d'un dossier (`404` si inconnu). |
| `GET /api/v1/internal/audit-logs` | `internal.audit.read` | Journal `AuditLog` global sans `ip_address` ni `user_agent` (`metadata` nettoyée par `sanitize_audit_metadata`). Filtres : `company_id`, `action`, `outcome`, `actor_type`, `actor_user_id`, `target_type`, `target_id`, `[from, to)` UTC. |
| `GET /api/v1/internal/support/companies/{company_id}/overview` | `internal.support.read` | Fiche entreprise consolidée (identité entreprise, dossiers, compteurs clés API/webhooks sans secret, `active_plan_code` + compteurs factures sans montants, 10 dernières notes support). |
| `GET /api/v1/internal/support/companies/{company_id}/notes` | `internal.support.read` | Notes support internes paginées de l'entreprise. Filtre : `category`. |
| `POST /api/v1/internal/support/companies/{company_id}/notes` | `internal.support.manage` | Ajoute une note support append-only (`category`, `target_type`, `target_id`, `body` `<= 2000` car.). Exige `X-CSRFToken`. |
| `GET /api/v1/internal/support/verifications` | `internal.support.read` | Recherche technique sur `Verification` (zéro CNI ni PII). Filtres : `company_id`, `environment`, `status`, `mode`, `[from, to)` UTC. |
| `GET /api/v1/internal/support/verifications/{verification_id}` | `internal.support.read` | Diagnostic technique d'une vérification (`document_count` uniquement, zéro document ni PII). |
| `GET /api/v1/internal/support/webhook-deliveries` | `internal.support.read` | Liste des livraisons `WebhookDelivery` (URL nettoyée, zéro secret). Filtres : `company_id`, `environment`, `status`, `event_type`, `endpoint_id`, `[from, to)` UTC. |
| `GET /api/v1/internal/support/webhook-deliveries/{delivery_id}` | `internal.support.read` | Détail technique d'une livraison webhook (zéro payload ni secret). |
| `POST /api/v1/internal/support/webhook-deliveries/{delivery_id}/replay` | `internal.support.manage` | Réarme une livraison `failed` vers `pending` avec `reason` obligatoire (`<= 500` car.). Exige `X-CSRFToken`. |
| `GET /api/v1/internal/support/usage` | `internal.support.read` | Consultation `UsageRecord` sans PII ni prix. Filtres : `company_id`, `environment`, `billing_status`, `verification_status`, `operation_type`, `is_simulated`, `[from, to)` UTC. |

*(12 chemins URL distincts / 13 opérations HTTP : `support/companies/{company_id}/notes` partage `GET` et `POST` via `internal_permission_by_method`, avec repli `required_internal_permission="internal.support.read"` pour garantir `405` sur `PATCH`/`DELETE`.)*

---

## 3. Matrice RBAC des 3 rôles internes (11 permissions internes)

Le catalogue interne est défini dans `apps/companies/services/seed.py` et migré via `companies.0007_seed_internal_admin_permissions` (avec ajout de `internal.overview.read` et `internal.support.manage`).

| Permission (`scope="internal"`) | `internal_super_admin` (11) | `internal_compliance_reviewer` (5) | `internal_support` (5) |
|---|---|---|---|
| `internal.companies.read` | Oui | Oui | Oui |
| `internal.companies.validate_onboarding` | Oui | Oui | Non |
| `internal.companies.approve_production` | Oui | Oui | Non |
| `internal.companies.manage_status` | Oui | Non | Non |
| `internal.staff.manage` | Oui | Non | Non |
| `internal.audit.read` | Oui | Oui | Oui |
| `internal.overview.read` | Oui | Oui | Oui |
| `internal.support.read` | Oui | Non (`403`) | Oui |
| `internal.support.manage` | Oui | Non (`403`) | Oui |
| `internal.billing.read` | Oui | Non (`403`) | Non (`403`) |
| `internal.billing.manage` | Oui | Non (`403`) | Non (`403`) |

- **MFA obligatoire** : tout compte staff interne doit avoir `is_internal_staff=True`, un `InternalRoleAssignment` en statut `active` (suspendu/révoqué → `403`), `UserMFA(status="enabled")` et un horodatage `mfa_verified_at` valide en session (`403` sinon).
- **CSRF** : obligatoire (`X-CSRFToken`) sur toutes les mutations `POST` (`notes`, `replay`).

---

## 4. Immutabilité d'`InternalSupportNote`

Le modèle `apps/internal_admin/models.py` (`InternalSupportNote`) stocke des notes internes strictement invisibles du tenant et protégées par **3 couches cumulatives** :

1. **Contraintes & ORM (`apps/internal_admin/models.py`)** :
   - `company` en `on_delete=models.PROTECT`.
   - Contraintes `CHECK` PostgreSQL : `ck_int_note_category_valid`, `ck_int_note_body_nonempty`, `ck_int_note_target_consistency` (`target_id` non nul impose `target_type` non vide).
   - `AppendOnlyInternalSupportNoteQuerySet` et `save()`/`delete()` refusent toute mise à jour (`save(update_fields=...)`, `force_update`, `update()`, `bulk_update()`, `bulk_create(update_conflicts=True)`) et toute suppression (`InternalAdminImmutabilityError`).
2. **Triggers PostgreSQL (`apps/internal_admin/migrations/0002_support_note_immutability_triggers.py`)** :
   - `trg_int_note_prevent_mutation` (`BEFORE UPDATE OR DELETE`) bloque toute modification ou suppression SQL directe.
   - `trg_int_note_prevent_truncate` (`BEFORE TRUNCATE`) bloque `TRUNCATE` hors GUC de test `sikaid.allow_audit_truncate = 'on'`.
3. **Privilèges PostgreSQL (`docker/postgres/sql/provision_roles.sql`)** :
   - `sikaid_app` ne dispose que de `SELECT, INSERT` sur `internal_admin_internalsupportnote` (`UPDATE`, `DELETE`, `TRUNCATE`, `REFERENCES`, `TRIGGER` révoqués pour `PUBLIC` et `sikaid_app`).
4. **Confidentialité de l'audit** :
   - `create_support_note()` journalise `internal.support_note_created` avec `note_id`, `category`, `target_type` et `target_id` uniquement — le texte libre `body` n'est **jamais** recopié dans `AuditLog.metadata`.

---

## 5. Replay contrôlé des livraisons webhook en échec

`replay_failed_webhook_delivery()` (`apps/internal_admin/services/support_webhooks.py`) exécute un réarmement atomique sous `transaction.atomic()` et verrou `WebhookDelivery.objects.select_for_update()` :

1. Validation du motif obligatoire `reason` (`1..500` caractères, `400` si vide/trop long).
2. Contrôles de préconditions (`409` en cas de conflit) :
   - entreprise non `closed` (`COMPANY_CLOSED`) ;
   - endpoint cible actif et non supprimé (`WEBHOOK_ENDPOINT_INACTIVE`) ;
   - livraison exclusivement en statut `failed` (`WEBHOOK_DELIVERY_NOT_FAILED`) et sous le plafond technique `SMALLINT`.
3. Réarmement respectant les contraintes `CHECK` PostgreSQL de `webhooks_webhookdelivery` : `max_attempts = attempt_count + 1`, `status = "pending"`, `failed_at = None`, `delivered_at = None`, `delivering_started_at = None`, `next_retry_at = now_utc`.
4. Journalisation `AuditAction.INTERNAL_SUPPORT_WEBHOOK_REPLAYED` (`internal.support_webhook_replayed`) avec `delivery_id`, `endpoint_id`, `previous_attempts`, `new_max_attempts` et `reason` (sans secret ni URL à query string).
5. Mise en file Celery `enqueue_webhook_delivery(delivery.id)` différée via `transaction.on_commit(...)`.

---

## 6. Garanties de confidentialité et en-têtes HTTP

- **En-têtes systématiques** sur toute réponse (`200`, `201`, `400`, `403`, `404`, `405`, `409`) : `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`.
- **Zéro CNI et zéro PII sur le support** : `/support/verifications` et `/support/verifications/{id}` exposent uniquement les métadonnées techniques (`id`, `status`, `comparison_result`, `field_verdicts`, `error_code`, `document_count`, horodatages), sans `declared_data_encrypted`, sans `storage_key`, sans `sha256` et sans fichier image.
- **Zéro secret ni query string webhook** : `sanitize_webhook_url_for_support()` supprime nom d'utilisateur, mot de passe, query string (`?token=...`) et fragment (`#...`) de `endpoint_url` ; `secret_encrypted`, `secret_prefix` et `payload` ne sont jamais exposés.
- **Audit global épuré** : `/internal/audit-logs` omet `ip_address` et `user_agent` et passe chaque `metadata` dans `sanitize_audit_metadata`.
- **Moindre privilège financier** : `/support/companies/{id}/overview` expose uniquement `active_plan_code`, `invoice_counts_by_status` et `overdue_invoices_count` (aucun montant ni ligne/paiement ; les montants globaux restent sur `/internal/overview` en chaînes `Decimal`, réservé aux agrégats plateforme sans PII).

---

## 7. OpenAPI, Postman et vérifications CI

- **OpenAPI** : les 12 chemins (13 opérations) sont documentés via `@extend_schema` en conservant strictement la baseline existante (`Warnings: 6 (6 unique)` / `Errors: 7 (7 unique)`).
- **Postman** : dossier `12. Administration interne & Support` (17 requêtes sans slash final) dans `docs/postman/sikaid.postman_collection.json`, 6 variables vides dans `docs/postman/sikaid.local.postman_environment.json` et documentation dans `docs/postman/README.md`.
- **Tests et CI** : les tests unitaires, triggers PG, services et API Phase 10 s'exécutent localement avec succès ; la suite complète incluant les tests `transactional_test` et les contrôles sous les rôles PostgreSQL dédiés `sikaid_test` / `sikaid_app` sera vérifiée automatiquement par la CI avant fusion de la Pull Request.
