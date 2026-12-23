# Phase 9 — Facturation B2B SikaID (Backend)

Ce document décrit l'architecture, les règles métier, les garanties d'intégrité PostgreSQL, les surfaces API (client et interne) et le périmètre de la **Phase 9 (`apps/billing`)**.

> **Hors périmètre strict** : aucun paiement en ligne automatisé (PSP / Stripe / Mobile Money automatique reportés), aucun frontend et aucun module d'administration globale/support (réservé à la Phase 10). Le dépôt `sikaid_ia` n'a pas été modifié.

---

## 1. Modèles tarifaires et historisation

| Modèle | Rôle | Contraintes clés |
|---|---|---|
| `PricingPlan` | Plan tarifaire B2B | `currency="XOF"` par défaut (ISO-4217 `^[A-Z]{3}$`), `tax_rate_percent` `Decimal(5,2)` entre `0.00` et `100.00` (défaut `0.00`), `bill_failed_requests=False` par défaut, `code` en minuscules unique |
| `PricingPlanRate` | Tarif unitaire historisé | `unit_price` `Decimal(14,2)` (`>= 0.00`), paliers optionnels `tier_min >= 1` et `tier_max >= tier_min`, fenêtre UTC semi-ouverte `[effective_from, effective_to)` |
| `CompanyPricingAssignment` | Rattachement entreprise ↔ plan | Fenêtre UTC semi-ouverte `[effective_from, effective_to)`, `PROTECT` sur `Company` et `PricingPlan` |
| `InvoiceSequence` | Compteur séquentiel annuel | Verrouillé par `select_for_update()` pour produire `SIK-YYYY-NNNNNN` sans collision |
| `Invoice` | Facture B2B | `invoice_number` unique (`NULL` en `draft`), contrainte unique partielle `uq_invoice_company_period_active` sur `(company, period_start, period_end)` où `status != 'voided'`, `amount_paid <= total_amount` |
| `InvoiceLine` | Ligne détaillée append-only | `units >= 1`, `unit_price >= 0.00`, `line_amount >= 0.00`, `tier_min >= 1` |
| `PaymentRecord` | Règlement manuel append-only | `amount > 0.00`, unicité `(company, reference)`, `method` validé (`bank_transfer`, `mobile_money_manual`, `cheque`, `cash`, `other`) |

### Non-chevauchement sans extension `SUPERUSER`
Le rôle de migration `sikaid_migrator` étant `NOSUPERUSER`, aucune extension PostgreSQL privilégiée (telle que `btree_gist`) n'est utilisée. Le non-chevauchement des fenêtres UTC `[effective_from, effective_to)` et des paliers inclusifs `[tier_min, tier_max]` est garanti **transactionnellement** :
- `add_plan_rate()` verrouille le `PricingPlan` parent via `select_for_update()` avant de vérifier tout chevauchement sur `(plan, operation_type, document_type)`.
- `assign_company_plan()` verrouille la `Company` via `select_for_update()` avant de vérifier tout chevauchement de période.
- Les bornes `effective_to > effective_from`, `tier_min >= 1` et `tier_max >= tier_min` sont renforcées par contraintes `CHECK` PostgreSQL.

---

## 2. Devise, précision monétaire et taxes

- Devise par défaut : **`XOF`** (configurable par plan, code ISO-4217 sur 3 lettres majuscules).
- Tous les calculs monétaires utilisent strictement **`Decimal`** avec arrondi **`ROUND_HALF_UP`** à 2 décimales (`Decimal("0.01")`).
- Les services (`to_decimal`) rejettent explicitement tout `float`, `bool`, `NaN` ou `Infinity`.
- Les API sérialisent tous les montants en chaînes décimales (`coerce_to_string=True`).
- La taxe est configurable par plan via `tax_rate_percent` (défaut `0.00`) ; un mélange de devises sur une même période est refusé (`400 MIXED_BILLING_CURRENCIES`).

---

## 3. Règles de comptage `UsageRecord` et paliers progressifs

- Les enregistrements **`sandbox`** et **`is_simulated=True`** sont **toujours exclus** de la facturation.
- `billing_status="counted"` → facturable.
- `billing_status="not_counted"` → exclu (comptabilisé dans `excluded_units`).
- `billing_status="pending_rule"` (échecs techniques) → exclu par défaut et facturable uniquement si `PricingPlan.bill_failed_requests=True`.
- **Tarification par paliers progressive (tranche par tranche)** : chaque palier `[tier_min, tier_max]` s'applique uniquement aux unités comprises dans cette tranche. Exemple : avec `1..100` à `50.00` et `101..500` à `40.00`, un volume de `150` est facturé `(100 × 50.00) + (50 × 40.00) = 7000.00`. Un volume dépassant les paliers définis échoue explicitement (`400 INCOMPLETE_PRICING_TIERS`).
- **Historisation stricte** : chaque opération `UsageRecord` est valorisée selon le plan et les tarifs actifs à son horodatage UTC `occurred_at`. Un changement tarifaire futur ne modifie jamais un relevé passé ni une facture déjà émise.

---

## 4. Cycle de vie des factures, immutabilité et règlements

### Statuts et propriété calculée `is_overdue`
```
draft -> issued -> partially_paid -> paid
  |        |              |
  +--------+--------------+-> voided
```
- Aucune suppression physique n'est autorisée (annulation via `voided` avec motif obligatoire ; refusé si `paid` ou déjà `voided`).
- `is_overdue` est calculé dynamiquement : `True` uniquement si `status in ("issued", "partially_paid")` et `due_at < now()` en UTC.
- `amount_due` est calculé dynamiquement : `total_amount - amount_paid`.

### Numérotation séquentielle et idempotence
- En `draft`, `invoice_number` vaut `None` (`NULL`).
- À l'émission (`issue_invoice`), le numéro **`SIK-YYYY-NNNNNN`** est alloué atomiquement via `InvoiceSequence` verrouillé par `select_for_update()`.
- Une seule facture active (`status != 'voided'`) peut exister pour `(company, period_start, period_end)` (`409 INVOICE_PERIOD_EXISTS`). Après annulation (`voided`), une nouvelle facture peut être créée proprement sur la même période.

### Immutabilité multi-couches (ORM + PostgreSQL + privilèges)
1. **ORM** (`apps/billing/models.py`) :
   - `Invoice` fige `company_id`, `invoice_number`, `period_start`, `period_end`, `currency`, `tax_rate_percent`, `subtotal_amount`, `tax_amount`, `total_amount`, `plan_snapshot`, `billable_units`, `issued_at`, `due_at`, `created_by_user_id` dès la sortie de `draft`, et interdit `update()`/`delete()` en masse.
   - `InvoiceLine` et `PaymentRecord` sont strictement append-only.
2. **Triggers PostgreSQL** (`apps/billing/migrations/0002_billing_immutability_triggers.py`, réversible) :
   - Bloquant `DELETE` sur `billing_invoice`, les mutations des champs figés après `draft`, toute mutation sur `paid`/`voided`, tout `UPDATE`/`DELETE` sur `billing_invoiceline` et `billing_paymentrecord`, et `TRUNCATE` hors GUC de test `sikaid.allow_audit_truncate = 'on'`.
3. **Privilèges PostgreSQL** (`docker/postgres/sql/provision_roles.sql`, appliqué via `docker/postgres/init/01-provision-roles.sh`) :
   - `sikaid_app` dispose uniquement de `SELECT, INSERT, UPDATE` sur `billing_invoice` (sans `DELETE`, `TRUNCATE`, `REFERENCES`, `TRIGGER`) et de `SELECT, INSERT` uniquement sur `billing_invoiceline` et `billing_paymentrecord`.
   - `PUBLIC` est explicitement révoqué sur ces opérations sensibles.

### Garde anti-trop-perçu (`PaymentRecord`)
- `record_manual_payment()` verrouille la facture via `select_for_update()`, refuse les statuts `draft`/`paid`/`voided` (`409 INVOICE_NOT_PAYABLE`), refuse les écarts de devise (`400 CURRENCY_MISMATCH`), refuse les références dupliquées (`409 DUPLICATE_PAYMENT_REFERENCE`) et rejette tout paiement tel que `amount_paid + amount > total_amount` (`400 INVOICE_OVERPAYMENT`).

---

## 5. Surfaces API, RBAC et sécurité

Toutes les routes sont **sans slash final** et renvoient systématiquement les en-têtes :
- `Cache-Control: no-store`
- `Pragma: no-cache`
- `X-Content-Type-Options: nosniff`

### Surface client (lecture seule, `Session + MFA + billing.read`)
Réservée exclusivement à **`owner`** et **`admin`** (`analyst` et `viewer` refusés en `403`, Admin sans MFA en `403`, anonyme en `403`, mutations `POST`/`PATCH`/`DELETE` en `405`).
- `GET /api/v1/companies/{company_id}/billing/plan` — plan actif et tarifs en vigueur (`plan: null` si aucun rattachement actif).
- `GET /api/v1/companies/{company_id}/billing/statement` — relevé périodique UTC (`?from=&to=`, défaut 30 j, max 366 j).
- `GET /api/v1/companies/{company_id}/billing/invoices` — liste paginée (**`draft` strictement exclus**, y compris avec `?status=draft`).
- `GET /api/v1/companies/{company_id}/billing/invoices/{invoice_id}` — détail avec lignes et règlements (`404` si brouillon, inexistant ou appartenant à une autre entreprise ; `403 TENANT_ACCESS_DENIED` si autre `company_id` dans l'URL).

### Surface interne (`/api/v1/internal/billing/...`, `Session + MFA + HasInternalPermission + CSRF`)
Réservée à **`internal_super_admin`** (`internal_support`, `internal_compliance_reviewer` et `owner` tenant refusés en `403`). Les mutations exigent le jeton CSRF (`X-CSRFToken`).
- `GET /api/v1/internal/billing/plans` (`internal.billing.read`)
- `POST /api/v1/internal/billing/plans` (`internal.billing.manage`)
- `GET /api/v1/internal/billing/plans/{plan_id}/rates` (`internal.billing.read`)
- `POST /api/v1/internal/billing/plans/{plan_id}/rates` (`internal.billing.manage`)
- `GET /api/v1/internal/billing/companies/{company_id}/assignments` (`internal.billing.read`)
- `POST /api/v1/internal/billing/companies/{company_id}/assignments` (`internal.billing.manage`)
- `GET /api/v1/internal/billing/invoices` (`internal.billing.read`, brouillons inclus)
- `POST /api/v1/internal/billing/invoices/draft` (`internal.billing.manage`)
- `GET /api/v1/internal/billing/invoices/{invoice_id}` (`internal.billing.read`, brouillons inclus)
- `POST /api/v1/internal/billing/invoices/{invoice_id}/issue` (`internal.billing.manage`)
- `POST /api/v1/internal/billing/invoices/{invoice_id}/void` (`internal.billing.manage`)
- `POST /api/v1/internal/billing/invoices/{invoice_id}/payments` (`internal.billing.manage`)

*(Les routes `plans`, `rates`, `assignments` partagent le même chemin entre `GET` et `POST` via `internal_permission_by_method` : 9 chemins URL distincts / 12 opérations HTTP.)*

### AuditLog et cloisonnement du Dashboard
- Les 7 actions `billing.*` (`plan_created`, `plan_rate_added`, `company_plan_assigned`, `invoice_draft_created`, `invoice_issued`, `invoice_voided`, `payment_recorded`) sont journalisées sans PII (clé `plan_ref` utilisée pour éviter la rédaction de `code` par `audit_logs`).
- Toutes les actions `billing.*` restent **exclues** de `TENANT_VISIBLE_AUDIT_ACTIONS` (`/dashboard/activity`).

---

## 6. OpenAPI et Postman

- `ENUM_NAME_OVERRIDES["InvoiceLifecycleStatusEnum"]` pointe vers `apps.billing.models.InvoiceStatus` dans `config/settings/base.py`, maintenant le schéma OpenAPI à sa baseline stricte (`Warnings: 6 (6 unique)` / `Errors: 7 (7 unique)`).
- La collection Postman (`docs/postman/sikaid.postman_collection.json`) intègre le dossier **`11. Facturation`** (`Interne`, `Client`, `Cas d'erreur`, 20 requêtes sans slash final), avec 4 variables vides dans `sikaid.local.postman_environment.json` (`billing_plan_id`, `billing_invoice_id`, `billing_from`, `billing_to`) et documentation mise à jour dans `docs/postman/README.md`.

---

## 7. Exécution des tests et vérification CI

- Les tests locaux couvrent les modèles, triggers PostgreSQL, services métier, RBAC client/interne, MFA, CSRF, masquage des brouillons et isolation multi-tenant.
- Les tests `transactional_test` et privilèges sous les rôles PostgreSQL dédiés **`sikaid_test` / `sikaid_app`** ne sont pas configurés dans le `.env` local et doivent être vérifiés par la CI avant fusion de la Pull Request.
