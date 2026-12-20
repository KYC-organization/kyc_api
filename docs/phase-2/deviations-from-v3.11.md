# Écarts factuels par rapport au design technique Phase 2 (V3.11) et dette connue

Ce document recense de manière factuelle les écarts constatés entre l'implémentation livrée en fin de Phase 2 et le document de référence [`docs/phase-2/technical-design.md`](technical-design.md) (V3.11), ainsi que la dette technique connue à traiter dans les phases suivantes.

---

## 1. Écarts par rapport à la V3.11

| # | Sujet | Spécification V3.11 | Implémentation réelle | Justification / Impact |
|---|---|---|---|---|
| 1 | **Noms d'index limités à 30 caractères** | Noms d'index descriptifs parfois supérieurs à 30 caractères dans les exemples de schéma. | Tous les `models.Index(name=...)` respectent la limite Django de 30 caractères (`models.E034`) : `idx_apikey_company_status`, `idx_apikey_status_expires_at`, `idx_comp_app_company_status`, `idx_membership_company_status`, `idx_invitation_company_status`, `idx_consumed_mfa_expires_at`, `idx_consumed_mfa_user_cons`, `idx_recovery_code_user_used`, `idx_audit_company_created`, `idx_audit_user_created`, `idx_audit_apikey_created`, `idx_audit_action_created`, `idx_audit_created_at`, `idx_company_status`. | Exigence du système de vérification Django (`models.E034`). Aucun impact fonctionnel ni sur les plans de requêtes PostgreSQL. |
| 2 | **`SET ... = 'off'` au lieu de `RESET` dans le test `TRUNCATE` d'`AuditLog`** | §9 / §11.7 mentionnent `RESET sikaid.allow_audit_truncate` (avec `SET ... = 'off'` en alternative) avant de tester le rejet de `TRUNCATE`. | `tests/test_audit_logs.py::test_audit_log_triggers_block_update_delete_and_unguarded_truncate` exécute `SET sikaid.allow_audit_truncate = 'off'`, vérifie l'exception du trigger `trg_audit_logs_prevent_truncate`, puis restaure la valeur initiale en bloc `finally`. | Sous PostgreSQL 16, `ALTER ROLE sikaid_test SET sikaid.allow_audit_truncate = 'on'` définit la valeur par défaut de session du rôle ; `RESET` ramène à `'on'` et non à vide. `SET ... = 'off'` prouve effectivement le blocage par le trigger. |
| 3 | **`template1` configuré en dev/CI** | §9 décrit le provisionnement sur la base `sikaid` et le rôle `sikaid_test`. | Lorsque `SIKAID_PROVISION_TEST_ROLE=true`, `docker/postgres/init/01-provision-roles.sh` applique en plus `docker/postgres/sql/provision_test_template.sql` sur `template1` (`REVOKE ALL ON SCHEMA public FROM PUBLIC`, `GRANT USAGE` pour `sikaid_app`, `ALTER DEFAULT PRIVILEGES` pour `sikaid_migrator` et `sikaid_test`). | Indispensable pour que les bases de test éphémères créées par Django (`test_sikaid` clonée depuis `template1`) héritent des privilèges moindres de `sikaid_app`. Strictement désactivé hors dev/CI (`SIKAID_PROVISION_TEST_ROLE=false`). |
| 4 | **`RESTRICT` au lieu de `PROTECT` sur `Membership.role` et `Invitation.role`** | §2.2 / §2.5 évoquent `PROTECT` côté ORM sur les FK vers `Role`. | `apps/companies/models.py` utilise `on_delete=models.RESTRICT` sur `Membership.role` et `Invitation.role`. | En Django ORM, `PROTECT` bloque la suppression en cascade en diamant depuis un ancêtre commun (`Company.delete()`), alors que `RESTRICT` bloque toute suppression directe d'un `Role` assigné (`role.delete()`) tout en autorisant `Company.delete()` sans `CompanyApplication` (§11.7). Les FK composites SQL #1 et #2 conservent `ON DELETE NO ACTION` / `RESTRICT`. |
| 5 | **Noms d'actions `AuditAction` avec underscores** | Plusieurs sections mentionnent des actions d'audit à titre indicatif. | `apps/audit_logs/models.py` (`AuditAction`) normalise l'ensemble du catalogue au format strict `<domaine>.<action_snake_case>` (ex. `company.onboarding_submitted`, `company.ownership_transferred`, `internal.role_assigned`, `internal.recovery_reset_mfa`, `internal.recovery_replace_admin`, `api_key.auth_failed`). | Uniformité et validation stricte par `TextChoices` dans `record_audit_event(...)`. |
| 6 | **Approbation/rejet d'une `CompanyApplication` depuis `submitted` et `under_review`** | §7.2 liste le graphe `submitted` → `under_review` → `approved`/`rejected`. | `apps/companies/services/internal_companies.py` (`REVIEWABLE_APPLICATION_STATUSES = {"submitted", "under_review"}`) autorise l'approbation et le rejet directement depuis `submitted` ou `under_review`. | En Phase 2, aucun endpoint séparé de prise en charge (`submitted` → `under_review`) n'est exposé ; autoriser les deux états évite un blocage du flux d'approbation interne tout en restant compatible avec un futur état `under_review`. |
| 7 | **Permissions `analyst` et `viewer` en lecture seule** | §5.1 / §5.2 définissent les 4 rôles système par entreprise (`owner`, `admin`, `analyst`, `viewer`) sans encore détailler les permissions KYC de la Phase 4. | `apps/companies/services/tenant_roles.py` attribue à `analyst` `company.read`, `members.read`, `roles.read`, `api_keys.read`, `audit_logs.read`, et à `viewer` `company.read`, `members.read`. | Périmètre minimal en lecture seule conforme au principe de moindre privilège en Phase 2 ; `analyst` sera enrichi avec les permissions de vérification KYC en Phase 4. |
| 8 | **Taux de throttling choisis** | §6 impose un throttling par IP et par email normalisé sur login, inscription et réinitialisation de mot de passe, sans figer des seuils numériques uniques. | `config/settings/base.py` (`REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"]`) configure : `login_ip: 20/min`, `login_email: 10/min`, `register_ip: 20/min`, `register_email: 10/min`, `password_reset_ip: 20/min`, `password_reset_email: 10/min`. | Seuils conservateurs adaptés à la Phase 2, configurables ultérieurement selon le trafic réel en production. |
| 9 | **Base Redis `/2` pour les challenges pré-authentification** | §3.4 / §6 exigent un stockage Redis dédié aux challenges pré-auth sans préciser le numéro de base. | `config/settings/base.py` utilise `PREAUTH_REDIS_URL` pointant par défaut sur `redis://redis:6379/2` (broker Celery sur `/0`, backend de résultats sur `/1`). | Isolement logique entre files Celery et état de sécurité pré-authentification (évite toute collision de clés ou purge accidentelle). |
| 10 | **Emplacement de `GIT_WORKFLOW.md` à la racine** | Le kit projet référence `GIT_WORKFLOW.md` à la racine du dépôt. | `GIT_WORKFLOW.md` reste à la racine du dépôt plutôt que sous `docs/`. | Continuité avec le kit projet initial (`AGENTS.md`, `README.md`, `ARCHITECTURE_AND_API.md`, `DEVELOPMENT_ROADMAP.md`). |

---

## 2. Dette connue

### 2.1 Absence de pipeline CI GitHub Actions
- Aucun workflow `.github/workflows/` n'est encore configuré.
- L'exécution des tests exige une instance PostgreSQL 16 avec les rôles provisionnés (`sikaid_migrator`, `sikaid_app`, `sikaid_test` + `template1`) ainsi que Redis 7.
- **Action future** : ajouter un workflow GitHub Actions lançant `ruff check .`, `manage.py check --deploy`, `manage.py makemigrations --check --dry-run`, le provisionnement des rôles PostgreSQL 16 et la suite `pytest` complète.

### 2.2 Séparation Docker Compose développement vs production
- `docker-compose.yml` est strictement conçu pour le développement local (`INSTALL_DEV="true"`, `manage.py runserver`, bind mount `.:/app`, fichier `.env` local, pas de serveur WSGI/ASGI de production ni de terminaison TLS).
- **Action future** : conserver `docker-compose.yml` pour le dev et définir une configuration de déploiement distincte (image sans dépendances de dev, Gunicorn/Uvicorn, `collectstatic`, secrets gérés hors disque, `SIKAID_PROVISION_TEST_ROLE=false`, réseau/proxy TLS).

### 2.3 Résolution de `last_used_ip` derrière un reverse proxy de confiance
- `apps/api_keys/authentication.py` (`_extract_client_ip`) ainsi que l'extraction d'IP pour `AuditLog` s'appuient actuellement sur `REMOTE_ADDR` uniquement.
- Ce choix évite toute usurpation via un en-tête `X-Forwarded-For` non authentifié, mais enregistrera l'adresse du reverse proxy (Nginx / ALB / Traefik) dès que l'API sera déployée derrière un frontal HTTP.
- **Action future** : intégrer une résolution explicite des en-têtes `X-Forwarded-For` filtrée par une liste blanche stricte de CIDR de proxies de confiance (variable d'environnement dédiée).

### 2.4 Fonctions longues à refactorer
Conformément au guide de style (`AGENTS.md`, repère de 5 à 20–30 lignes utiles par fonction), les services transactionnels suivants concentrent verrouillage, validations métier, écritures et audit dans des fonctions longues à découper en helpers privés cohésifs lors d'une passe de refactoring dédiée :
- `apps/api_keys/services/lifecycle.py` : `create_api_key` (71 lignes), `rotate_api_key` (77 lignes), `revoke_api_key` (46 lignes), `_create_persisted_api_key_with_retry` (39 lignes), `expire_due_api_keys` (33 lignes).
- `apps/companies/services/team.py` : `change_member_role` (107 lignes), `update_custom_role` (100 lignes), `remove_member` (77 lignes), `create_custom_role` (69 lignes), `delete_custom_role` (62 lignes), `_resolve_custom_role_permissions` (40 lignes), `_assert_actor_can_manage_target_membership` (31 lignes).
- `apps/companies/services/governance.py` : `transfer_ownership` (128 lignes), `close_company` (92 lignes).

### 2.5 Avertissements OpenAPI (`drf-spectacular`) lors de `check --deploy`
- `python manage.py check --deploy` sous `config.settings.prod` ne remonte **aucun warning de sécurité Django (`security.*`)** et termine avec le code de sortie `0`, mais signale **12 avertissements `drf-spectacular`** :
  - `drf_spectacular.W001` (5 occurrences) : `ApiKeyAuthentication` et `PreAuthCookieAuthentication` ne disposent pas encore d'une `OpenApiAuthenticationExtension` déclarée.
  - `drf_spectacular.W002` (7 occurrences) : vues `APIView` sans `serializer_class` ni décorateur `@extend_schema` (`CompanyAPIKeyRevokeView`, `InternalApplicationApproveOnboardingView`, `InternalApplicationApproveProductionView`, `InternalCompanyCloseView`, `InternalStaffReactivateView`, `CompanyCloseView`, `CompanyInvitationRevokeView`).
- **Action future** : déclarer les extensions OpenAPI d'authentification et annoter ces vues avec `@extend_schema` pour obtenir un schéma OpenAPI sans avertissement.

### 2.6 Couverture de tests complémentaire (§11.7 — sous-cas mineurs)
La passe finale §11.7 montre deux sous-cas mineurs couverts indirectement mais sans assertion dédiée de bout en bout :
- `POST /api/v1/auth/logout` directement sur une session déjà expirée (`idle` ou `absolute`) et assertion explicite sur l'effacement du cookie `sessionid` dans la réponse `401 SESSION_EXPIRED`.
- Vérification dédiée de la non-actualisation de `last_activity_at` sur un `403` réel issu du RBAC tenant, du rejet CSRF ou d'une `Company` suspendue/fermée (actuellement couvert par les tests de statut HTTP `403` générique et `403 MFA_REQUIRED`), ainsi que sur une requête pré-auth portant simultanément un cookie de session.
