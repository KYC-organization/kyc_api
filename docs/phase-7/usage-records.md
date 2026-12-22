# Consommation SikaID — `UsageRecord`, idempotence et agrégations (Phase 7)

Ce document décrit l'architecture, les garanties d'immutabilité et d'idempotence, les règles d'agrégation en **UTC** ainsi que les contrats API en lecture seule de la consommation (**Phase 7**).

> **Portée et données rétroactives** : le comptage démarre exclusivement à partir du déploiement de la Phase 7. **Les vérifications terminales (`completed` ou `failed`) antérieures à ce déploiement ne possèdent pas de `UsageRecord`**, et aucun rattrapage rétroactif n'est exécuté automatiquement.

---

## 1. Modèle `UsageRecord` immuable et sécurité PostgreSQL

Le modèle [`UsageRecord`](../../apps/usage/models.py) enregistre chaque opération terminale éligible sous forme d'un journal strictement en **ajout seul** (*append-only*), isolé par entreprise (`company`) et environnement (`environment`).

### 1.1 Défense en profondeur contre toute altération ou suppression

1. **Niveau ORM Django (`UsageRecord` & `UsageRecordQuerySet`)** :
   - `save()` refuse toute mise à jour d'un enregistrement existant (`not self._state.adding`, `force_update`, `update_fields`) en levant `UsageRecordImmutabilityError`.
   - `delete()`, `QuerySet.update()`, `QuerySet.bulk_update()` et `QuerySet.delete()` lèvent `UsageRecordImmutabilityError`.
   - `QuerySet.bulk_create()` n'autorise que l'insertion pure et rejette `update_conflicts` (upsert interdit).
   - Aucune suppression en cascade : `company` utilise `on_delete=models.PROTECT` et les références `verification_id` et `api_key_id` sont stockées en UUID bruts sans `ForeignKey` en cascade.
2. **Niveau PostgreSQL 16 (triggers & contraintes `CHECK` dans `apps/usage/migrations/0001_initial.py`)** :
   - Trigger `trg_usage_records_prevent_mutation` (`BEFORE UPDATE OR DELETE FOR EACH ROW`) : rejette toute modification ou suppression directe en base.
   - Trigger `trg_usage_records_prevent_truncate` (`BEFORE TRUNCATE FOR EACH STATEMENT`) : bloque `TRUNCATE`, sauf lorsque la GUC `sikaid.allow_audit_truncate = 'on'` est positionnée sur le rôle `sikaid_test` (provisionné uniquement en dev/CI lorsque `SIKAID_PROVISION_TEST_ROLE=true`, **jamais** en staging ni en production).
   - Contraintes `CHECK` : valeurs énumérées valides, `units >= 1`, `idempotency_key` non vide, `country` non vide en majuscules, cohérence terminale (`completed` sans `error_code` ; `failed` sans `comparison_result`).
3. **Niveau privilèges du rôle runtime `sikaid_app`** (`docker/postgres/sql/provision_roles.sql`) :
   - `REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE usage_usagerecord FROM PUBLIC;`
   - `REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE usage_usagerecord FROM sikaid_app;`
   - `GRANT SELECT, INSERT ON TABLE usage_usagerecord TO sikaid_app;`
   - `ALTER ROLE sikaid_app RESET sikaid.allow_audit_truncate;` et `ALTER ROLE sikaid_migrator RESET sikaid.allow_audit_truncate;`

### 1.2 Rejouer le provisionnement des rôles sur une base existante

Après avoir appliqué la migration `usage.0001_initial` (qui pose les triggers et tente le `GRANT`/`REVOKE` sur `sikaid_app` s'il existe déjà), rejouer de manière idempotente le script de provisionnement des rôles sur un volume PostgreSQL existant :

```powershell
docker compose exec -T db sh /docker-entrypoint-initdb.d/01-provision-roles.sh
```

---

## 2. Enregistrement atomique, idempotence et `billing_status`

### 2.1 Enregistrement intra-transactionnel sur transition terminale

L'enregistrement est exécuté par [`record_verification_usage`](../../apps/usage/services/recording.py) via le hook enregistré sur `apps.verifications.services.processing.invoke_verification_usage_recorder` **à l'intérieur de la même transaction `transaction.atomic()`** que chaque passage en état terminal (`completed` ou `failed`), aussi bien dans le worker de traitement (`apps/verifications/services/processing.py`) que dans le rattrapage périodique Beat (`apps/verifications/services/recovery.py`) :

- **Atomicité stricte** : si l'insertion du `UsageRecord` échoue (erreur de contrainte ou de base), toute la transaction externe est annulée (*rollback*). Aucune vérification ne peut donc devenir terminale sans son `UsageRecord`.
- **Savepoint & double contrainte d'unicité** : `record_verification_usage` ouvre un savepoint (`with transaction.atomic():`) et s'appuie sur deux contraintes uniques PostgreSQL :
  - `uq_usage_record_verification_id` sur `verification_id` ;
  - `uq_usage_record_idempotency_key` sur `idempotency_key` (déterministe : `verification:<verification_id>:terminal`).
- **Zéro double comptage (retries Celery / Beat)** : en cas de collision exacte (même `verification_id` et même `idempotency_key`), le savepoint absorbe `IntegrityError` et retourne `(existing, False)` sans annuler la transaction englobante.
- **Détection de collision anormale** : si `verification_id` existe déjà avec une autre `idempotency_key` (ou inversement), une erreur explicite `UsageValidationError` (`code="USAGE_IDEMPOTENCY_CONFLICT"`, statut `409`) est levée au lieu de masquer le conflit.
- **Découplage des webhooks** : l'envoi de notifications webhook reste planifié après commit (`transaction.on_commit(...)`) ; une indisponibilité ou erreur du hook webhook n'annule jamais le `UsageRecord` déjà commité.

### 2.2 Opérations comptées et `billing_status` neutre (Phase 9 pour la tarification)

- **Opérations comptées (MVP)** : uniquement `document_extraction` (mode `extraction`) et `document_verification` (mode `verification`), à raison de `1` unité chacune (`units = 1`).
- **Statut neutre `billing_status`** :
  - `counted` : vérification `live` réelle terminée en `completed` ;
  - `pending_rule` : vérification `live` réelle terminée en `failed` (statut conservé en attente des règles contractuelles) ;
  - `not_counted` : environnement `sandbox` ou exécution simulée (`is_simulated = true`).
- **Aucun prix, aucune devise, aucune taxe** : aucune donnée tarifaire ou financière n'est stockée ni calculée en Phase 7 ; les règles de tarification et de facturation sont reportées à la **Phase 9**, sans avoir à modifier les enregistrements immuables existants.

---

## 3. Agrégations et requêtes strictement en UTC

Les services [`apps/usage/services/queries.py`](../../apps/usage/services/queries.py) et [`apps/usage/services/aggregations.py`](../../apps/usage/services/aggregations.py) exécutent toutes les lectures et calculs sans aucune donnée personnelle (*PII*) ni champ tarifaire.

### 3.1 Règle unique de fenêtre temporelle `[from, to)` en UTC

- Toutes les bornes sont normalisées en **UTC** :
  - une date seule `YYYY-MM-DD` devient `YYYY-MM-DDT00:00:00Z` ;
  - un horodatage ISO-8601 avec fuseau est converti en UTC (un horodatage naïf est rejeté en `400`).
- Le filtrage applique un intervalle **semi-ouvert** :
  ```text
  occurred_at >= from  AND  occurred_at < to
  ```
- Si `from >= to`, la requête est rejetée en `400 Bad Request` (`INVALID_USAGE_PERIOD`).
- Sur `/usage/summary`, si `from` et `to` sont tous deux omis, une fenêtre par défaut des **30 derniers jours UTC** jusqu'à l'instant courant est appliquée.

### 3.2 Granularité et plafond de `366` jours pour `granularity=day`

- Valeurs supportées pour `granularity` : `day` (défaut) et `month`.
- Les troncatures PostgreSQL utilisent explicitement `tzinfo=UTC` (`TruncDay(..., tzinfo=UTC)` / `TruncMonth(..., tzinfo=UTC)`).
- Pour `granularity=day`, la plage `(to - from)` est plafonnée à **`366` jours maximum** ; au-delà, l'API renvoie `400 Bad Request` (`code: "USAGE_RANGE_TOO_LARGE"`), invitant à utiliser `granularity=month` ou à réduire la plage.

### 3.3 Structure calculée du résumé (`/usage/summary`)

- `timezone` : `"UTC"`
- `granularity` : `"day"` ou `"month"`
- `period` : `{"from": ..., "to": ...}`
- `filters` : filtres appliqués (`environment`, `verification_status`, `billing_status`, `operation_type`, `document_type`, `comparison_result`, `api_key_id`)
- `totals` : `total_records`, `total_units`, `counted_units`, `not_counted_units`, `pending_rule_units`, `completed_records`, `failed_records`, `simulated_records` (toujours des entiers `>= 0`, jamais `null` sur une plage vide)
- Ventilations : `by_environment`, `by_verification_status`, `by_billing_status`, `by_operation_type`, `by_document_type`, `by_comparison_result`
- Série temporelle : `timeseries` (`YYYY-MM-DD` pour `day`, `YYYY-MM` pour `month`)

---

## 4. Surfaces API (lecture seule, zéro PII)

Toutes les routes de consommation sont exposées **sans slash final**, retournent `Cache-Control: no-store` et `Pragma: no-cache`, et refusent toute méthode d'écriture (`POST`, `PUT`, `PATCH`, `DELETE`) avec **`405 Method Not Allowed`**.

### 4.1 Surface Dashboard entreprise (`/api/v1/companies/{company_id}/usage/...`)

- **Authentification & sécurité** : session Django + **MFA obligatoire** (`RequireMFAIfMandatory`) + `HasTenantPermission` (`READ_COMPANY_STATUSES` : lisible y compris en `suspended`, bloqué en `403` si `closed`).
- **Matrice RBAC (`usage.read`)** :
  - **Owner**, **Admin**, **Analyst** : accès autorisé en lecture (`200 OK`).
  - **Viewer** : strictement refusé (**`403 Forbidden`**).
- **Isolation multi-tenant** : l'accès à un autre `company_id` retourne `403 TENANT_ACCESS_DENIED` (comportement standard de `HasTenantPermission`) ; un filtre `?api_key_id=<clé_autre_entreprise>` sur son propre `company_id` retourne `count: 0` sans aucune fuite.

| Méthode | Route | Permission | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/companies/{company_id}/usage/summary` | `usage.read` | Résumé agrégé en UTC (totaux, ventilations, série temporelle). |
| `GET` | `/api/v1/companies/{company_id}/usage/records` | `usage.read` | Liste paginée des `UsageRecord` (zéro PII, zéro prix). |

### 4.2 Surface API B2B (`/api/v1/usage/...`)

- **Authentification** : `Authorization: Api-Key <secret>` uniquement (aucune session, aucun cookie, aucun CSRF).
- **Scope requis** : `usage:read` (`HasAPIKeyScope("usage:read")`).
- **Cloisonnement strict `(company, environment)`** : déduit exclusivement de la clé API (`sk_test_*` → `sandbox`, `sk_live_*` → `live`). Passer un paramètre `?environment=` divergent de celui de la clé renvoie **`400 Bad Request`**.

| Méthode | Route | Scope | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/usage/summary` | `usage:read` | Résumé agrégé en UTC pour `(company, environment)` de la clé API. |
| `GET` | `/api/v1/usage/records` | `usage:read` | Historique paginé des `UsageRecord` pour `(company, environment)` de la clé API. |

### 4.3 Pagination, filtres et garantie zéro PII

- **Pagination** : `?page=<n>&page_size=<m>` (défaut `20`, plafond strict `100`).
- **Validation des filtres** : tout filtre invalide (`from`, `to`, `granularity`, `environment`, `verification_status`, `billing_status`, `operation_type`, `document_type`, `comparison_result`, `api_key_id`) retourne `400 Bad Request` au format uniforme `{"code": "...", "detail": "..."}` (jamais `500`).
- **Zéro PII & zéro prix** : les réponses n'exposent ni image, ni `last_name`, `first_names`, `date_of_birth`, `document_number`, `mrz`, `declared_data`, `external_reference`, ni aucun champ `price`, `amount`, `currency` ou `tax`.
- **Postman** : la collection [docs/postman/sikaid.postman_collection.json](../postman/sikaid.postman_collection.json) inclut le scope `usage:read` lors de la création de clé API et le dossier `09. Consommation`.
