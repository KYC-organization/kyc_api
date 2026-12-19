# SikaID — Phase 2 : Conception technique V3.11 (Identity, Organizations & Multi-Tenant Access Control)

---

## 1. État réel du dépôt (socle Phase 1) et décisions figées

- **Socle Phase 1** (`develop` @ `5e23f34`) : Python 3.12, Django 5.2, DRF 3.16, `drf-spectacular`, PostgreSQL 16 & Redis 7 isolés sur le réseau interne Docker (`sikaid_internal`), Celery 5.5, Pytest, Ruff. Une seule application locale existante : `apps.common` (`/api/v1/health`). Aucune migration applicative dans Git ; le volume local `sikaid_postgres_data` contient les 15 migrations Django par défaut de Phase 1 (0 utilisateur, 0 donnée métier).
- **Décisions structurantes figées** :
  1. **Modèle `User`** : `AbstractUser` personnalisé (`AUTH_USER_MODEL = "users.User"`), PK UUID, `username = None`, `email` normalisé en minuscules (`strip().lower()`).
  2. **Tenant Dashboard** : explicite dans l’URL `/api/v1/companies/{company_id}/...`.
  3. **API Key B2B** : en-tête unique `Authorization: Api-Key <secret>`, totalement disjoint des sessions/cookies/CSRF/MFA.
  4. **Activation Sandbox** : `pending_validation` → `sandbox` uniquement après validation initiale par SikaID interne.
  5. **Activation Production** : `sandbox` → `active` uniquement après approbation interne d’une `CompanyApplication` (jamais automatique).
  6. **Multi-Owners** : plusieurs `Owner` actifs autorisés par entreprise, attribuables uniquement par un `Owner` existant, avec protection permanente du dernier `Owner` actif.
  7. **Transfert de propriété** : interdit en `pending_validation`, `suspended`, `closed` ; autorisé en `sandbox` et `active`. Cible déjà `Owner` rejetée (`409 TARGET_ALREADY_OWNER`). Si le destinataire ne possède pas encore de MFA activé, le transfert est autorisé, ses sessions existantes sont invalidées par rotation de `session_nonce`, et l’enrôlement MFA devient obligatoire avant toute opération privilégiée.
  8. **Obligation MFA & entreprises fermées** : MFA obligatoire pour tout `InternalRoleAssignment` actif et tout `Membership` actif `Owner`/`Admin` sur une entreprise non `closed` (`pending_validation`, `sandbox`, `active`, `suspended`). Les entreprises `closed` ne sont plus soumises à l’obligation MFA.
  9. **RBAC Interne Phase 2** : modèle `InternalRoleAssignment` (dans `apps/companies`), un seul rôle interne non révoqué par collaborateur, 3 rôles internes protégés (`internal_super_admin`, `internal_compliance_reviewer`, `internal_support`).
  10. **Usage unique durable des challenges MFA** : registre PostgreSQL `ConsumedMFAChallenge` avec insertion atomique `ON CONFLICT (challenge_hash) DO NOTHING RETURNING id`. PostgreSQL est l’unique source de vérité ; Redis n’est jamais l’unique garantie d’anti-rejeu.
  11. **Sessions Dashboard** : expiration absolue **8 heures** (`28800 s`) + expiration d’inactivité **30 minutes** (`1800 s`), timestamps Unix entiers (`JSONSerializer`), `_get_session_auth_hash()` basé sur `salted_hmac` avec `session_nonce` et compatibilité `SECRET_KEY_FALLBACKS`, liste blanche stricte des codes HTTP actualisant `last_activity_at`.
  12. **Hasher principal** : **`Argon2id`** (`argon2-cffi`), avec `PBKDF2PasswordHasher` en fallback (`MD5PasswordHasher` uniquement en `config.settings.test`).
  13. **Emails** : `console` en `dev`, `locmem` en `test`, `SMTP` en `staging`/`prod`, déclenchés via **Celery** dans `transaction.on_commit(...)`.
  14. **AuditLog** : UUID immuables sans clés étrangères vers `User`, `Company` ou `APIKey`.
  15. **État `pending_validation`** : seul le `Owner` fondateur consulte et suit la demande ; interdits : transfert de propriété, modifications d’équipe, invitations, rôles personnalisés et toute clé API.
  16. **Politique d’expiration des `APIKey`** : obligatoire dans les deux environnements — **`sandbox` : 90 jours par défaut / 90 jours max** ; **`live` : 365 jours par défaut / 365 jours max** ; rotation anticipée autorisée ; période de grâce **24 h** par défaut (**0 à 168 h**) ; `pepper_version` pour rotation du pepper sans coupure ; révocation d’une clé déjà expirée ou révoquée → **`409 API_KEY_ALREADY_INACTIVE`**.
  17. **Dépendances à ajouter en Phase 2** : `argon2-cffi`, `pyotp`, `cryptography`, `django-cors-headers`.

---

## 2. Modèles de données, contraintes Django 5.2 / PostgreSQL 16 et FK composites

### 2.1 Modèles `apps/users` (`AUTH_USER_MODEL = "users.User"`)
- **`User`** (`AbstractUser`) :
  - `id` (`UUIDField`, PK, défaut `uuid4`), `username = None` (absent du schéma SQL), `email` (`EmailField(unique=True)`, normalisé `strip().lower()`), `USERNAME_FIELD = "email"`, `REQUIRED_FIELDS = []`, `UserManager` dédié.
  - `is_email_verified` (`BooleanField`, défaut `False`), `is_internal_staff` (`BooleanField`, défaut `False` — projection synchronisée par le cycle de vie `InternalRoleAssignment`, voir section 5.3), `session_nonce` (`UUIDField`, défaut `uuid4`), `password_changed_at` (`DateTimeField`, nullable).
  - **Séparation stricte des 3 niveaux d’autorité** : (1) `is_staff`/`is_superuser` réservés à l’administration technique Django uniquement (jamais utilisés par la logique métier KYC) ; (2) `InternalRoleAssignment` (+ `is_internal_staff` synchronisé) pour l’administration interne métier SikaID ; (3) `Membership` + `Role(scope="tenant")` pour les clients B2B. `user.groups` et `user.user_permissions` ne sont **jamais** utilisés par le RBAC SikaID.
- **`UserMFA`** :
  - `id` (`UUIDField`, PK), `user` (`OneToOneField(User, on_delete=CASCADE)`), `method` (`totp`), `status` (`pending` | `enabled` | `disabled`), `secret_encrypted` (chiffré via `MFA_ENCRYPTION_KEY` distincte de `DJANGO_SECRET_KEY`), `confirmed_at` (nullable), `last_used_timestep` (`BigIntegerField`, nullable), `failed_attempts` (`PositiveSmallIntegerField`, défaut `0`), `locked_until` (`DateTimeField`, nullable), `created_at`, `updated_at`.
- **`ConsumedMFAChallenge`** *(registre PostgreSQL durable d’usage unique des challenges pré-auth)* :
  - `id` (`UUIDField`, PK), `challenge_hash` (`CharField(max_length=64, unique=True)` — SHA-256 hexadécimal du jeton brut, jamais le jeton en clair), `user` (`ForeignKey(User, on_delete=CASCADE, related_name="consumed_mfa_challenges")`), `purpose` (`mfa_verify` | `mfa_enrollment`), `consumed_at` (`DateTimeField`, défaut `timezone.now`), `expires_at` (`DateTimeField`, `null=False` — date d’expiration exacte du challenge sous-jacent).
  - Index : `Index(fields=("expires_at",), name="idx_consumed_mfa_challenge_expires_at")` (purge périodique Celery Beat) et `Index(fields=("user", "consumed_at"), name="idx_consumed_mfa_challenge_user_consumed")`.
- **`RecoveryCode`** : `id` (UUID PK), `user` (FK `CASCADE`), `code_hash` (`CharField`), `used_at` (nullable), `created_at`.
- **`PasswordResetToken`** & **`EmailVerificationToken`** : `id` (UUID PK), `user` (FK `CASCADE`), `token_hash` (`CharField(64)`, unique — SHA-256), `expires_at`, `used_at` (nullable), `revoked_at` (nullable), `created_at`.

### 2.2 Modèles `apps/companies` (Organisations, RBAC Tenant et RBAC Interne)
- **`Company`** : `id` (UUID PK), `name`, `slug` (unique), `country_code` (défaut `"TG"`), `status` (`pending_validation` | `sandbox` | `active` | `suspended` | `closed`), `closed_at` (nullable), `closed_by` (FK `User`, `SET_NULL`, null=True), `created_at`, `updated_at`.
- **`CompanyApplication`** : `id` (UUID PK), `company` (FK `PROTECT`), `application_type` (`onboarding` | `production_upgrade` | `kyb_renewal`), `submitted_by` (FK `SET_NULL`, null=True), champs légaux, `status` (`draft` | `submitted` | `under_review` | `changes_requested` | `approved` | `rejected` | `withdrawn`), `reviewed_by` (FK `SET_NULL`, null=True), `reviewed_at` (nullable), `rejection_reason` (blank=True), `submitted_at` (nullable), `created_at`, `updated_at`.
- **`PlatformPermission`** : `id` (UUID PK), `code` (unique), `name`, `description`, `scope` (`tenant` | `internal`), `is_owner_exclusive` (bool, défaut `False`), `is_active` (bool).
- **`Role`** : `id` (UUID PK), `company` (FK `CASCADE`, null=True), `scope` (`tenant` | `internal`), `code` (nullable pour rôles custom), `name`, `description`, `is_system` (bool), `is_protected` (bool), `created_by` (FK `SET_NULL`, null=True), `created_at`, `updated_at`.
- **`RolePermission`** : `id` (UUID PK), `role` (FK `CASCADE`), `permission` (FK `PROTECT`), `scope` (`tenant` | `internal`), `created_at`.
- **`Membership`** *(clients B2B exclusivement)* : `id` (UUID PK), `user` (FK `CASCADE`), `company` (FK `CASCADE`), `role` (FK `PROTECT`), `status` (`active` | `suspended` | `removed`), `joined_at`, `invited_by` (FK `SET_NULL`, null=True), `removed_at` (nullable), `removal_reason` (`CharField(64)`, blank=True), `created_at`, `updated_at`.
- **`Invitation`** : `id` (UUID PK), `company` (FK `CASCADE`), `email` (normalisé minuscules), `role` (FK `PROTECT`), `invited_by` (FK `SET_NULL`, null=True), `token_hash` (unique), `status` (`pending` | `accepted` | `revoked` | `expired`), `expires_at`, `accepted_at` (nullable), `accepted_by` (FK `SET_NULL`, null=True), `created_at`, `updated_at`.
- **`InternalRoleAssignment`** *(administration interne SikaID exclusivement — source de vérité du statut interne)* : `id` (UUID PK), `user` (FK `PROTECT`), `role` (FK `PROTECT`), `role_scope` (`CharField(default="internal", editable=False)`), `status` (`active` | `suspended` | `revoked`), `assigned_by` (FK `SET_NULL`, null=True), `suspended_at` (nullable), `suspended_by` (FK `SET_NULL`, null=True), `revoked_at` (nullable), `revoked_by` (FK `SET_NULL`, null=True), `created_at`, `updated_at`.

### 2.3 Modèles `apps/api_keys` et `apps/audit_logs`
- **`APIKey`** : `id` (UUID PK), `company` (FK `CASCADE`), `created_by` (FK `SET_NULL`, null=True), `rotated_from` (FK `self`, `SET_NULL`, null=True), `name`, `environment` (`sandbox` | `live`), `prefix` (unique), `key_hash` (unique), `pepper_version` (`PositiveSmallIntegerField`, défaut `1`), `default_ttl_days` (`PositiveSmallIntegerField`), `expires_at` (`DateTimeField(null=False)`), `status` (`active` | `revoked` | `expired`), `last_used_at` (nullable), `last_used_ip` (nullable), `revoked_at` (nullable), `revoked_by` (FK `SET_NULL`, null=True), `created_at` (`DateTimeField(default=timezone.now)`), `updated_at`.
- **`APIKeyScope`** (`id` UUID, `code` unique, `description`, `is_active`) et **`APIKeyScopeAssignment`** (`api_key` FK `CASCADE`, `scope` FK `PROTECT`).
- **`AuditLog`** (`apps/audit_logs`) : `id` (UUID PK), `company_id` (`UUIDField`, null=True, indexé), `actor_type` (`user` | `api_key` | `system`), `actor_user_id` (`UUIDField`, null=True, indexé), `actor_api_key_id` (`UUIDField`, null=True, indexé), `action` (`TextChoices`, indexé), `target_type`, `target_id` (`UUIDField`, null=True), `outcome` (`success` | `failure` | `denied`), `metadata` (`JSONField` assaini), `ip_address`, `user_agent`, `request_id`, `created_at` (indexé).

### 2.4 Contraintes Django 5.2 (100 % compatibles PostgreSQL 16, zéro `NOW()` dans `CHECK`)

| Modèle | Contraintes Django 5.2 (`Meta.constraints`) |
|---|---|
| **`User`** | `CheckConstraint(condition=Q(email=Lower("email")), name="ck_user_email_lowercase")` *(combiné à `email = EmailField(unique=True)` : 1 seul index B-tree unique)* |
| **`ConsumedMFAChallenge`** | `CheckConstraint(condition=Q(purpose__in=["mfa_verify", "mfa_enrollment"]), name="ck_consumed_mfa_challenge_purpose_valid")` ; `CheckConstraint(condition=Q(expires_at__gt=F("consumed_at")), name="ck_consumed_mfa_challenge_expires_after_consumed")` *(combiné à `challenge_hash = CharField(max_length=64, unique=True)` : 1 seul index B-tree unique)* |
| **`Invitation`** | `CheckConstraint(condition=Q(email=Lower("email")), name="ck_invitation_email_lowercase")` ; `UniqueConstraint(fields=("company", "email"), condition=Q(status="pending"), name="uq_pending_invitation_company_email")` |
| **`Role`** | `CheckConstraint(condition=(Q(scope="tenant", company__isnull=False) \| Q(scope="internal", company__isnull=True)), name="ck_role_scope_company_consistency")` ; `UniqueConstraint(F("company"), Lower("name"), condition=Q(company__isnull=False), name="uq_role_company_name_lower")` ; `UniqueConstraint(fields=("company", "code"), condition=Q(company__isnull=False, code__isnull=False), name="uq_role_company_code")` ; `UniqueConstraint(fields=("code",), condition=Q(company__isnull=True, code__isnull=False), name="uq_internal_role_code")` ; `UniqueConstraint(fields=("id", "company"), name="uq_role_id_company")` ; `UniqueConstraint(fields=("id", "scope"), name="uq_role_id_scope")` |
| **`PlatformPermission`** | `UniqueConstraint(fields=("id", "scope"), name="uq_permission_id_scope")` ; `CheckConstraint(condition=(~Q(is_owner_exclusive=True) \| Q(scope="tenant")), name="ck_owner_exclusive_permission_tenant_only")` |
| **`RolePermission`** | `UniqueConstraint(fields=("role", "permission"), name="uq_role_permission")` |
| **`Membership`** | `UniqueConstraint(fields=("user", "company"), name="uq_membership_user_company")` ; `CheckConstraint(condition=(Q(status="removed", removed_at__isnull=False) \| (~Q(status="removed") & Q(removed_at__isnull=True))), name="ck_membership_removed_at_bidirectional")` |
| **`InternalRoleAssignment`** | `CheckConstraint(condition=Q(role_scope="internal"), name="ck_internal_assignment_scope_internal")` ; `CheckConstraint(condition=Q(status__in=["active", "suspended", "revoked"]), name="ck_internal_assignment_status_valid")` ; `UniqueConstraint(fields=("user",), condition=Q(status__in=["active", "suspended"]), name="uq_non_revoked_internal_role_per_user")` ; `CheckConstraint(condition=(Q(status="active", suspended_at__isnull=True, suspended_by__isnull=True, revoked_at__isnull=True, revoked_by__isnull=True) \| Q(status="suspended", suspended_at__isnull=False, revoked_at__isnull=True, revoked_by__isnull=True) \| Q(status="revoked", revoked_at__isnull=False)), name="ck_internal_assignment_lifecycle_consistency")` |
| **`CompanyApplication`** | `UniqueConstraint(fields=("company",), condition=Q(status__in=["draft", "submitted", "under_review", "changes_requested"]), name="uq_open_application_per_company")` |
| **`APIKey`** | `expires_at = DateTimeField(null=False)` ; `UniqueConstraint(fields=("prefix",), name="uq_api_key_prefix")` ; `UniqueConstraint(fields=("key_hash",), name="uq_api_key_hash")` ; `CheckConstraint(condition=Q(environment__in=["sandbox", "live"]), name="ck_api_key_environment_valid")` ; `CheckConstraint(condition=Q(status__in=["active", "revoked", "expired"]), name="ck_api_key_status_valid")` ; `CheckConstraint(condition=Q(expires_at__gt=F("created_at")), name="ck_api_key_expires_after_created")` ; `CheckConstraint(condition=(Q(environment="sandbox", expires_at__lte=ExpressionWrapper(F("created_at") + timedelta(days=90), output_field=DateTimeField())) \| Q(environment="live", expires_at__lte=ExpressionWrapper(F("created_at") + timedelta(days=365), output_field=DateTimeField()))), name="ck_api_key_max_lifetime_from_created")` ; `CheckConstraint(condition=(Q(environment="sandbox", default_ttl_days__gte=1, default_ttl_days__lte=90) \| Q(environment="live", default_ttl_days__gte=1, default_ttl_days__lte=365)), name="ck_api_key_default_ttl_by_environment")` ; `CheckConstraint(condition=(Q(status="revoked", revoked_at__isnull=False) \| (~Q(status="revoked") & Q(revoked_at__isnull=True, revoked_by__isnull=True))), name="ck_api_key_revocation_consistency")` ; `CheckConstraint(condition=Q(pepper_version__gte=1), name="ck_api_key_pepper_version_positive")` |
| **`APIKeyScopeAssignment`** | `UniqueConstraint(fields=("api_key", "scope"), name="uq_api_key_scope")` |
| **`AuditLog`** | `CheckConstraint(condition=(Q(actor_type="user", actor_user_id__isnull=False, actor_api_key_id__isnull=True) \| Q(actor_type="api_key", actor_api_key_id__isnull=False, actor_user_id__isnull=True, company_id__isnull=False) \| Q(actor_type="system", actor_user_id__isnull=True, actor_api_key_id__isnull=True)), name="ck_audit_log_actor_consistency")` |

### 2.5 Clés étrangères composites PostgreSQL (`migrations.RunSQL`, `connection.vendor == "postgresql"`) : arbitrage `NO ACTION` vs `RESTRICT`

En métier KYC SikaID, la suppression physique de `User`, `Company`, `PlatformPermission` ou des `Role` protégés est interdite (cycle de vie logique : `User.is_active=False`, `Company.status="closed"`, `Membership.status="removed"`, `InternalRoleAssignment.status="revoked"`). Une `Company` possédant une `CompanyApplication` (`on_delete=PROTECT`) ne peut d’ailleurs jamais être supprimée via l’ORM (cohérent avec l’interdiction de suppression physique) ; le test `DELETE` de `Company` utilise donc une `Company` sans `CompanyApplication`.

- **Arbitrage `ON DELETE NO ACTION` vs `ON DELETE RESTRICT` pour les FK composites #1 (`companies_membership`) et #2 (`companies_invitation`)** :
  - **`RESTRICT`** est évalué **immédiatement ligne par ligne** et n’est jamais différable : lors d’une suppression ensembliste ou d’une cascade SQL touchant à la fois `companies_role` et `companies_membership`/`companies_invitation`, il peut échouer prématurément selon l’ordre interne de parcours des lignes par PostgreSQL.
  - **`NO ACTION`** est évalué **en fin d’instruction SQL** : il offre **exactement la même protection** contre la suppression directe d’un `Role` encore référencé (`DELETE FROM companies_role` échoue avec `ForeignKeyViolation`), tout en étant plus robuste lors de suppressions ensemblistes / cascadées sur `Company` en SQL brut et parfaitement cohérent avec le `Collector` Django ORM (qui supprime `Membership` et `Invitation` avant `Role`).
  - **Décision tranchée** : adopter **`ON DELETE NO ACTION ON UPDATE RESTRICT`** pour les FK composites **#1** (`companies_membership`) et **#2** (`companies_invitation`), conserver **`ON DELETE RESTRICT`** pour **#3** (`companies_internalroleassignment`, sans cascade) et **#5** (`companies_rolepermission.permission`, `PROTECT`), et **`ON DELETE CASCADE`** pour **#4** (`companies_rolepermission.role`, aligné sur `CASCADE`). *(Note : comme Django crée les FK mono-colonnes en `NO ACTION` sans `ON DELETE CASCADE` SQL, un `DELETE FROM companies_company` nu en SQL brut sans purge préalable des enfants reste bloqué par les FK mono-colonnes ; la suppression via ORM `company.delete()` sur une `Company` sans `CompanyApplication` ou en SQL brut ordonné réussit sans conflit.)*

| # | Table enfant | Colonnes FK composite | Table & contrainte `UNIQUE` cible | `ON DELETE` SQL | `ON UPDATE` SQL | Compatibilité Django ORM (`on_delete`) |
|---|---|---|---|---|---|---|
| **1** | `companies_membership` | `(role_id, company_id)` | `companies_role (id, company_id)` (`uq_role_id_company`) | **`NO ACTION`** | `RESTRICT` | `Membership.role` est `PROTECT`, `Membership.company` est `CASCADE`. Vérifié en fin d’instruction : bloque la suppression directe d’un rôle assigné et reste robuste lors des suppressions cascadées/ensemblistes sur `Company`. |
| **2** | `companies_invitation` | `(role_id, company_id)` | `companies_role (id, company_id)` (`uq_role_id_company`) | **`NO ACTION`** | `RESTRICT` | `Invitation.role` est `PROTECT`, `Invitation.company` est `CASCADE`. Vérifié en fin d’instruction : bloque la suppression directe d’un rôle référencé et reste robuste lors des suppressions cascadées/ensemblistes sur `Company`. |
| **3** | `companies_internalroleassignment` | `(role_id, role_scope)` | `companies_role (id, scope)` (`uq_role_id_scope`) | `RESTRICT` | `RESTRICT` | `InternalRoleAssignment.role` et `user` sont `PROTECT`. Interdit la suppression d’un rôle interne affecté ou la mutation de `Role.scope`. |
| **4** | `companies_rolepermission` | `(role_id, scope)` | `companies_role (id, scope)` (`uq_role_id_scope`) | **`CASCADE`** | `RESTRICT` | `RolePermission.role` est `CASCADE`. Supprimer un rôle custom non assigné purge automatiquement ses `RolePermission` en Django ORM comme en SQL, tout en bloquant la mutation de `Role.scope`. |
| **5** | `companies_rolepermission` | `(permission_id, scope)` | `companies_platformpermission (id, scope)` (`uq_permission_id_scope`) | `RESTRICT` | `RESTRICT` | `RolePermission.permission` est `PROTECT`. Interdit la suppression ou le changement de `scope` d’une permission encore référencée par un rôle. |

---

## 3. Sessions Django 5.2, MFA, PostgreSQL vs Redis, Concurrence, CORS et CSRF

### 3.1 `_get_session_auth_hash()` avec `salted_hmac` (Django 5.2 + `SECRET_KEY_FALLBACKS`)
Dans `apps/users/models.py`, `User` surcharge **uniquement** `_get_session_auth_hash(self, secret=None)` afin de conserver nativement `get_session_auth_hash()` et `get_session_auth_fallback_hash()` de Django 5.2 (`AbstractBaseUser`) :

```python
from django.utils.crypto import constant_time_compare, salted_hmac


class User(AbstractUser):
    ...

    def _get_session_auth_hash(self, secret: str | None = None) -> str:
        """Calcule l'HMAC-SHA256 liant le hash du mot de passe au session_nonce."""
        key_salt = "apps.users.models.User.get_session_auth_hash"
        value = f"{self.password}:{self.session_nonce}"
        return salted_hmac(
            key_salt,
            value,
            secret=secret,
            algorithm="sha256",
        ).hexdigest()
```

- **Compatibilité `SECRET_KEY_FALLBACKS`** : `get_session_auth_hash()` utilise `settings.SECRET_KEY` ; `get_session_auth_fallback_hash()` itère `settings.SECRET_KEY_FALLBACKS`. `django.contrib.auth.get_user(request)` et `update_session_auth_hash(request, user)` fonctionnent nativement.
- **Revalidation post-verrou** (`apps/users/services/sessions.py`) :
  ```python
  def is_session_hash_valid(user: User, session_hash: str | None) -> bool:
      """Valide le hash de session contre la clé active et les SECRET_KEY_FALLBACKS."""
      if not session_hash:
          return False
      if constant_time_compare(session_hash, user.get_session_auth_hash()):
          return True
      return any(
          constant_time_compare(session_hash, fallback_hash)
          for fallback_hash in user.get_session_auth_fallback_hash()
      )
  ```
- **Niveaux de contrôle des sessions** :
  1. `AuthenticationMiddleware` rejette toute requête entrant après le `COMMIT` d’une rotation de `session_nonce` (`AnonymousUser` → `401`).
  2. `SessionTimeoutMiddleware` + `RequireMFAIfMandatory` vérifient les durées 8 h / 30 min, l’obligation MFA actuelle en base et `session["mfa_verified_at"]`.
  3. Les **mutations privilégiées** acquièrent `User.select_for_update()` puis revalident `is_session_hash_valid` et le MFA **après** verrouillage.
  4. Les **endpoints de lecture (`GET`)** ne posent pas de verrou `User.select_for_update()` : une lecture en vol déjà passée par les middlewares quelques millisecondes avant le `COMMIT` d’une révocation peut s’achever sur son snapshot `READ COMMITTED` ; la révocation s’applique dès la requête `GET` suivante.

### 3.2 Sessions Django (`JSONSerializer` safe) et comportement complet de `SessionTimeoutMiddleware`
- `JSONSerializer` ne sérialisant pas `datetime`, la session stocke uniquement des **timestamps Unix entiers (`int`)** et `set_expiry()` reçoit exclusivement un **entier de secondes relatives (`int`)**.
- Configuration : `SESSION_SAVE_EVERY_REQUEST = False`, `SESSION_COOKIE_AGE = 28800`, `SESSION_COOKIE_HTTPONLY = True`, `SESSION_COOKIE_SECURE = True` (prod).
- **Initialisation unique** (`open_authenticated_session(request, user, mfa_verified)` après `login(request, user)` — `django.contrib.auth.login()` appelant déjà `cycle_key()`/`flush()` en interne, aucun appel supplémentaire à `cycle_key()` n’est nécessaire ici) :
  ```python
  login(request, user)  # cycle_key() / flush() déjà géré par Django
  now_ts = int(timezone.now().timestamp())
  request.session["session_created_at"] = now_ts
  request.session["session_absolute_expires_at"] = now_ts + 28800
  request.session["last_activity_at"] = now_ts
  if mfa_verified:
      request.session["mfa_verified_at"] = now_ts
  request.session.set_expiry(28800)  # int pur, 100 % JSON-safe
  ```
- **Placement dans `MIDDLEWARE`** : immédiatement après `AuthenticationMiddleware` (après `SessionMiddleware` et `CsrfViewMiddleware`).
- **Mécanisme explicite `skip_idle_touch` (endpoints passifs de polling)** :
  - `SessionTimeoutMiddleware` implémente **`process_view(self, request, view_func, view_args, view_kwargs)`**.
  - `process_view` inspecte le drapeau `skip_idle_touch` posé soit par un décorateur `@skip_idle_touch` sur la fonction de vue (`getattr(view_func, "skip_idle_touch", False)`), soit en attribut de classe sur une vue DRF (`getattr(getattr(view_func, "view_class", None), "skip_idle_touch", False)`), et enregistre `request._skip_idle_touch = True` sur l’objet `request`.
  - Le contrôle de sortie lit ensuite `getattr(request, "_skip_idle_touch", False)` pour ne jamais prolonger `last_activity_at` sur un endpoint passif.
- **Liste blanche stricte des codes HTTP autorisés à actualiser `last_activity_at` (deny-by-default)** :
  ```python
  IDLE_TOUCH_ALLOWED_STATUS_CODES: frozenset[int] = frozenset({
      # Réponses de succès métier
      200, 201, 202, 204,
      # Redirections légitimes
      301, 302, 303, 304, 307, 308,
      # Erreurs fonctionnelles non sécuritaires d'un utilisateur authentifié et autorisé
      400, 404, 405, 409, 422,
  })
  ```
  - **Tout code HTTP absent de `IDLE_TOUCH_ALLOWED_STATUS_CODES` est refusé par défaut** et n’actualise **jamais** `last_activity_at` — notamment `401`, `403` (MFA obligatoire non vérifié `RequireMFAIfMandatory`, échec CSRF, refus RBAC tenant/interne, action interdite sur `Company` `pending_validation`/`suspended`/`closed`), `429`, tous les `4xx` non documentés (`402`, `406`, `407`, `408`, `410`, `413`, `415`, `423`, `451`, etc.), `1xx` et tous les `5xx`.
  - **Note explicite sur `404`** : une réponse `404` actualise `last_activity_at` (utilisateur légitime accédant à une ressource supprimée/introuvable) ; ce **risque résiduel est accepté** car strictement borné par l’expiration absolue de **8 heures** et par le throttling DRF.
- **Comportement exact de `SessionTimeoutMiddleware`** :
  1. **À l’entrée (avant `self.get_response(request)`)** :
     - Si `not request.user.is_authenticated` → délègue directement à `get_response(request)`.
     - Si la route est `POST /api/v1/auth/logout` ou un endpoint technique public (`/api/v1/health`, `/api/v1/auth/csrf`) → délègue sans rejeter ni toucher `last_activity_at`.
     - Lit `now_ts = int(timezone.now().timestamp())`, `abs_exp = request.session.get("session_absolute_expires_at")`, `last_act = request.session.get("last_activity_at")`.
     - **Expiration absolue (8 h)** : si `not isinstance(abs_exp, int)` ou `now_ts >= abs_exp` → appelle `logout(request)` (`session.flush()` + `AnonymousUser()`), **court-circuite la vue**, ne modifie plus `request.session`, et retourne **`JsonResponse({"code": "SESSION_EXPIRED", "detail": "Votre session a expiré."}, status=401)`** avec `Cache-Control: no-store` (`SessionMiddleware` supprime le cookie `sessionid`).
     - **Expiration d’inactivité (30 min)** : si `not isinstance(last_act, int)` ou `(now_ts - last_act) > 1800` → appelle `logout(request)`, **court-circuite la vue**, ne modifie plus `request.session`, et retourne **`JsonResponse({"code": "SESSION_IDLE_TIMEOUT", "detail": "Votre session a expiré pour inactivité."}, status=401)`** avec `Cache-Control: no-store`.
  2. **À la sortie (après `response = self.get_response(request)`) — sauvegarde contrôlée de `last_activity_at`** :
     - Exécutée **après** la vue pour empêcher toute résurrection de session après `logout(request)` / `session.flush()`.
     - Conditions cumulatives obligatoires :
       1. `request.user.is_authenticated` est toujours `True` ;
       2. `request.session.session_key is not None` et `"session_absolute_expires_at" in request.session` et `"last_activity_at" in request.session` ;
       3. La requête n’est pas authentifiée par `APIKey` et `not getattr(request, "_skip_idle_touch", False)` ;
       4. **`response.status_code in IDLE_TOUCH_ALLOWED_STATUS_CODES`** *(liste blanche stricte, deny-by-default)* ;
       5. `now_ts < request.session["session_absolute_expires_at"]` **et** `(now_ts - request.session["last_activity_at"]) >= 60`.
     - Si les 5 conditions sont remplies :
       ```python
       remaining_seconds = request.session["session_absolute_expires_at"] - now_ts
       request.session["last_activity_at"] = now_ts
       request.session.set_expiry(max(1, remaining_seconds))
       ```

### 3.3 Obligation MFA (source de vérité unique, multi-entreprises et entreprises fermées)
- **Définition exacte de `user_requires_mandatory_mfa(user)`** (injectée depuis `apps/companies` via `config/auth_wiring.py`) :
  ```python
  def user_requires_mandatory_mfa(user: User) -> bool:
      has_active_internal_role = InternalRoleAssignment.objects.filter(
          user=user,
          status="active",
      ).exists()
      if has_active_internal_role:
          return True
      return Membership.objects.filter(
          user=user,
          status="active",
          role__code__in=("owner", "admin"),
      ).exclude(company__status="closed").exists()
  ```
- **Périmètre** : inclut tout `InternalRoleAssignment(status="active")` et tout `Membership(status="active", role__code__in=("owner", "admin"))` sur une entreprise `pending_validation`, `sandbox`, `active` ou `suspended` ; **exclut** les entreprises `closed` et les affectations internes `suspended`/`revoked`.
- **Multi-entreprises** :
  - `Owner` sur A (`pending_validation`/`sandbox`/`active`/`suspended`) + `Viewer` sur B → MFA obligatoire globalement sur tout le compte.
  - `Owner` sur A (`closed`) + `Viewer` sur B (`active`), sans rôle interne actif → `False` ; si le MFA était activé, il devient volontaire.
  - `Owner` sur A (`closed`) + `Admin` sur B (`sandbox`) **ou** `InternalRoleAssignment(status="active")` → `True`.

### 3.4 Séparation PostgreSQL vs Redis, Idempotence `ConsumedMFAChallenge`, Anti-rejeu et Politique de verrouillage MFA
**Principe fondamental** : PostgreSQL et Redis sont **deux systèmes indépendants** sans transaction partagée. Toute garantie d’usage unique, d’anti-rejeu et de verrouillage brute-force repose **exclusivement sur PostgreSQL** (`ConsumedMFAChallenge`, `UserMFA.last_used_timestep`, `RecoveryCode.used_at`, `UserMFA.failed_attempts`/`locked_until`).

#### A. Stratégie transactionnelle ciblée d’insertion idempotente dans `ConsumedMFAChallenge` (`ON CONFLICT (challenge_hash) DO NOTHING RETURNING id`)
Toute consommation d’un challenge pré-auth passe exclusivement par une requête SQL paramétrée **`INSERT ... ON CONFLICT (challenge_hash) DO NOTHING RETURNING id`** :

```python
def consume_mfa_challenge(
    *,
    challenge_hash: str,
    user: User,
    purpose: str,
    consumed_at: datetime,
    expires_at: datetime,
) -> bool:
    """Consomme durablement un challenge pré-auth en base.

    Retourne True si la ligne vient d'être insérée, False en cas de conflit sur
    UNIQUE(challenge_hash). Les violations NOT NULL et CHECK lèvent toujours
    IntegrityError (même en présence d'un doublon challenge_hash) ; une FK
    user_id invalide lève IntegrityError lorsque challenge_hash est nouveau.
    """
    table = connection.ops.quote_name(ConsumedMFAChallenge._meta.db_table)
    pk_param = ConsumedMFAChallenge._meta.pk.get_db_prep_save(
        uuid.uuid4(), connection=connection
    )
    user_id_param = ConsumedMFAChallenge._meta.get_field("user").get_db_prep_save(
        user.pk, connection=connection
    )
    consumed_at_param = ConsumedMFAChallenge._meta.get_field("consumed_at").get_db_prep_save(
        consumed_at, connection=connection
    )
    expires_at_param = ConsumedMFAChallenge._meta.get_field("expires_at").get_db_prep_save(
        expires_at, connection=connection
    )
    sql = (
        f"INSERT INTO {table} "
        "(id, challenge_hash, user_id, purpose, consumed_at, expires_at) "
        "VALUES (%s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (challenge_hash) DO NOTHING "
        "RETURNING id"
    )
    with connection.cursor() as cursor:
        cursor.execute(
            sql,
            [
                pk_param,
                challenge_hash,
                user_id_param,
                purpose,
                consumed_at_param,
                expires_at_param,
            ],
        )
        return cursor.fetchone() is not None
```

- **Propriétés exactes sur PostgreSQL 16 (et compatible SQLite ≥ 3.35 via `get_db_prep_save`)** :
  1. **Évaluation `NOT NULL` et `CHECK` avant détection du conflit** : PostgreSQL évalue les contraintes `NOT NULL` et `CHECK` (`ck_consumed_mfa_challenge_purpose_valid`, `ck_consumed_mfa_challenge_expires_after_consumed`) **avant** l’arbitrage `ON CONFLICT (challenge_hash)`. Toute violation `NOT NULL` ou `CHECK` **lève donc toujours `IntegrityError`**, même lorsqu’une ligne avec ce `challenge_hash` existe déjà.
  2. **Comportement exact de la clé étrangère `user_id`** : en PostgreSQL, les FK sont vérifiées via triggers `AFTER INSERT`. Ainsi :
     - Si `challenge_hash` **est nouveau**, la ligne est insérée et une FK `user_id` invalide lève `IntegrityError` ;
     - Si `challenge_hash` **est déjà présent**, `ON CONFLICT (challenge_hash) DO NOTHING` n’insère aucune ligne : la FK n’est pas vérifiée et la fonction retourne `False`.
     - En pratique, l’appelant détient **toujours** un verrou `User.objects.select_for_update()` sur l’utilisateur avant d’appeler `consume_mfa_challenge()`, ce qui garantit l’existence en base de `user_id` et rend le risque FK négligeable.
  3. **Zéro empoisonnement de transaction sur doublon `challenge_hash`** : en cas de collision sur `(challenge_hash)`, `ON CONFLICT (challenge_hash) DO NOTHING` n’émet aucune erreur et laisse la transaction PostgreSQL externe **100 % active** (`RETURNING id` renvoie 0 ligne ⇒ `False`).
  4. **Sémantique booléenne exacte pour chaque appelant** :
     - `mfa/confirm` & `mfa/verify` (succès) : `if not consume_mfa_challenge(...): raise PreAuthAlreadyUsedError()` (rollback propre de la transaction externe).
     - `mfa/confirm` & `mfa/verify` (5ᵉ échec → lockout) : tolère `False` sans casser la sauvegarde de `failed_attempts`/`locked_until`.
     - `POST /api/v1/auth/logout` pré-authentifié : tolère `False` (100 % idempotent → `204 No Content`), et n’écrit `AuditLog(action="auth.preauth.logout")` que si `consumed is True`.

#### B. Politique exacte de verrouillage MFA (`failed_attempts`, `locked_until` et compteur Redis `attempts`)
- **Constantes** : `MFA_MAX_FAILED_ATTEMPTS = 5`, `MFA_LOCKOUT_DURATION = timedelta(minutes=15)`.
- **Autorité des compteurs** :
  - **PostgreSQL (`UserMFA.failed_attempts` et `UserMFA.locked_until`) fait seul foi** pour le verrouillage anti-brute-force.
  - Le compteur Redis `attempts` stocké dans le payload du challenge pré-auth partage la même **limite de 5 tentatives** (`MFA_MAX_FAILED_ATTEMPTS = 5`) : il sert de garde-fou rapide et de signal de suppression best-effort du challenge au 5ᵉ échec, mais ne se substitue jamais au compteur PostgreSQL (une perte/expiration Redis ou un nouveau challenge ne réinitialise jamais `UserMFA.failed_attempts` ni `locked_until`).
- **Cycle d’évaluation exact en PostgreSQL (sous verrous `User` → `UserMFA`)** :
  1. **Verrouillage actif** (`user_mfa.locked_until is not None and user_mfa.locked_until > now`) : rejet immédiat **`429 MFA_LOCKED`** (`retry_after` en secondes) sans modifier `failed_attempts` ni prolonger `locked_until`.
  2. **Expiration du verrouillage** (`user_mfa.locked_until is not None and user_mfa.locked_until <= now`) : réinitialise immédiatement **`user_mfa.failed_attempts = 0`** et **`user_mfa.locked_until = None`** avant évaluation de la tentative courante (aucun verrouillage permanent involontaire ni re-verrouillage au 1er échec post-lockout).
  3. **Échec de vérification (TOTP invalide/rejoué ou `RecoveryCode` invalide)** :
     - `user_mfa.failed_attempts += 1`.
     - Si `user_mfa.failed_attempts >= 5` : `user_mfa.locked_until = now + timedelta(minutes=15)`, brûlage durable via `consume_mfa_challenge(...)`, `AuditLog(action="auth.mfa.locked", outcome="denied")` → `COMMIT` PG → `redis.delete()` best-effort + effacement cookie `sikaid_preauth` → **`429 MFA_LOCKED`**.
     - Si `user_mfa.failed_attempts < 5` : sauvegarde `failed_attempts` (et `locked_until = None`), `AuditLog(outcome="failure")` → `COMMIT` PG → incrémentation best-effort de `attempts` dans Redis (si `attempts >= 5`, `redis.delete()` best-effort) → **`401 INVALID_MFA_CODE`**.
  4. **Succès de vérification** : remet systématiquement `user_mfa.failed_attempts = 0` et `user_mfa.locked_until = None`.

#### C. Challenge Redis et moment exact de consommation par endpoint
- **Challenge Redis (`preauth:<sha256(raw_token)>`)** :
  - Payload JSON : `{"user_id": str, "session_nonce": str, "purpose": "mfa_verify" | "mfa_enrollment", "created_at": int, "expires_at": int, "attempts": int}`.
  - TTL : **5 min** (`300 s`, `mfa_verify`) / **10 min** (`600 s`, `mfa_enrollment`). Cookie `sikaid_preauth` (`HttpOnly`, `Secure` prod, `SameSite="Lax"`, `Path="/api/v1/auth/"`, host-only).
  - Si Redis est indisponible en lecture (`RedisError`) → **fail-closed immédiat (`503 SERVICE_UNAVAILABLE`)**.

| Endpoint | Mode | Consommation (`ConsumedMFAChallenge`) ? | Comportement exact PostgreSQL & Redis |
|---|---|---|---|
| **`POST /api/v1/auth/mfa/enroll`** | Pré-auth (`mfa_enrollment`) | **NON** *(le challenge reste actif pour `mfa/confirm`)* | Lecture Redis (`purpose == "mfa_enrollment"`). Sous `transaction.atomic()` : verrous `User` → `UserMFA` ; vérifie `is_active`, `session_nonce`, `challenge_expires_at > now`, lockout, **`not ConsumedMFAChallenge.exists(challenge_hash)`**, absence de `UserMFA(status="enabled")` (`409`). Crée/remplace `UserMFA(status="pending")` + `AuditLog`. Conserve le challenge Redis. |
| **`POST /api/v1/auth/mfa/enroll`** | Session auth (volontaire) | **N/A** | Verrous `User` → `UserMFA` ; vérifie `is_session_hash_valid`, lockout, absence de `UserMFA(status="enabled")`. Crée/remplace `UserMFA(status="pending")`. |
| **`POST /api/v1/auth/mfa/confirm`** | Pré-auth (`mfa_enrollment`) | **OUI sur succès** et **OUI au 5ᵉ échec** ; **NON sur échecs 1–4** | Lecture Redis (`purpose == "mfa_enrollment"`). Sous `transaction.atomic()` : verrous `User` → `UserMFA` ; vérifie `is_active`, `session_nonce`, `challenge_expires_at > now`, `status == "pending"`, lockout (+ reset si expiré), absence dans `ConsumedMFAChallenge`. <br>• **TOTP valide** : `consume_mfa_challenge(...)` (rejette `401` si `False`), active `UserMFA(status="enabled", confirmed_at=now, last_used_timestep=matched_timestep, failed_attempts=0, locked_until=None)`, crée 10 `RecoveryCode`, `AuditLog` → **`COMMIT` PG** → `redis.delete()` best-effort → efface cookie `sikaid_preauth` → `open_authenticated_session(..., mfa_verified=True)` → renvoie les `RecoveryCode` une seule fois (`Cache-Control: no-store`). <br>• **TOTP invalide** : règle de verrouillage B ci-dessus. |
| **`POST /api/v1/auth/mfa/confirm`** | Session auth (volontaire) | **N/A** | Verrous `User` → `UserMFA`, vérifie `is_session_hash_valid` + lockout (+ reset si expiré). Si TOTP valide : active `UserMFA`, génère `RecoveryCode`, **tourne `session_nonce`** (invalide autres appareils), `AuditLog` → `COMMIT` → conserve la seule session courante (`cycle_key()` — car `login()` n’est pas rappelé ici — + `update_session_auth_hash` + `session["mfa_verified_at"] = now_ts`). |
| **`POST /api/v1/auth/mfa/verify`** | Pré-auth (`mfa_verify`) | **OUI sur succès** et **OUI au 5ᵉ échec** ; **NON sur échecs 1–4** | Lecture Redis (`purpose == "mfa_verify"`). Sous `transaction.atomic()` : verrous `User` → `UserMFA` (→ `RecoveryCode` si recovery code) ; vérifie `is_active`, `session_nonce`, `challenge_expires_at > now`, `status == "enabled"`, lockout (+ reset si expiré), absence dans `ConsumedMFAChallenge`. <br>• **TOTP valide (`matched_timestep > last_used_timestep`) ou `RecoveryCode` non utilisé** : `consume_mfa_challenge(...)` (rejette `401` si `False`), met à jour `last_used_timestep` (ou `recovery_code.used_at = now`), `failed_attempts = 0`, `locked_until = None`, `AuditLog` → **`COMMIT` PG** → `redis.delete()` best-effort → efface cookie `sikaid_preauth` → `open_authenticated_session(..., mfa_verified=True)`. <br>• **Échec / rejeu TOTP** : règle de verrouillage B ci-dessus. |
| **`POST /api/v1/auth/logout`** | Pré-auth (`sikaid_preauth`) | **OUI (idempotent)** *(si challenge non expiré)* | Sous `transaction.atomic()` (verrou `User`) : appelle `consume_mfa_challenge(...)` (`ON CONFLICT (challenge_hash) DO NOTHING RETURNING id`) ; écrit `AuditLog` uniquement si `consumed is True` → `COMMIT` PG → `redis.delete()` best-effort + efface cookie `sikaid_preauth` → `204 No Content`. |

- **Purge `ConsumedMFAChallenge`** : tâche périodique Celery Beat (`purge_expired_consumed_mfa_challenges`) supprimant par lots les lignes dont `expires_at < timezone.now() - timedelta(hours=1)`.

### 3.5 Parcours MFA complet après promotion, ré-invitation privilégiée OU transfert de propriété (`Viewer`/`Analyst`/Custom sans MFA → `Owner`/`Admin`)
Identique pour `assign_membership_role` (promotion vers `Admin`/`Owner`), `accept_invitation` (nouveau membre ou réactivation d’un `Membership` `removed` sur un rôle `Owner`/`Admin`), `transfer_ownership`, `assign_internal_role` et `reactivate_internal_role` :
1. **Dans la transaction PostgreSQL** : attribution du rôle privilégié + si `UserMFA(user=target_user, status="enabled")` absent (ou systématiquement sur rôle interne), rotation immédiate **`target_user.session_nonce = uuid.uuid4()`** avant `COMMIT`.
2. **Invalidation immédiate** : toutes les sessions Django et tous les challenges Redis existants de `target_user` deviennent invalides dès le `COMMIT` (`401`). Toute mutation concurrente en vol est bloquée après verrou `User.select_for_update()`.
3. **Reconnexion & pré-authentification `mfa_enrollment`** : `POST /api/v1/auth/login` constate `user_requires_mandatory_mfa == True` et MFA inactif → **aucune session Django n’est créée** ; émission du challenge Redis `purpose="mfa_enrollment"` (TTL 10 min) + cookie `sikaid_preauth`.
4. **Accès cloisonné** : seuls `POST /api/v1/auth/mfa/enroll`, `POST /api/v1/auth/mfa/confirm` et `POST /api/v1/auth/logout` acceptent `sikaid_preauth` (`PreAuthCookieAuthentication` + `enforce_csrf`). Tout autre endpoint retourne `401`.
5. **Session Django ouverte uniquement après `COMMIT` de `mfa/confirm`** (1er TOTP validé + `ConsumedMFAChallenge` inséré + `UserMFA.status = "enabled"` + `RecoveryCode` générés une seule fois).
6. **Abandon, expiration ou échec** :
   - *Abandon / `logout`* : `consume_mfa_challenge()` + `DEL` Redis + effacement cookie ; `UserMFA` reste `pending` ou absent ; aucune session Django ; reconnexion ultérieure relance `mfa_enrollment`.
   - *Expiration (10 min)* : `401 PREAUTH_EXPIRED` + effacement cookie → nouveau `login` requis.
   - *5 échecs TOTP* : `UserMFA.locked_until = now + 15 min` + `consume_mfa_challenge()` + `DEL` Redis → après 15 min, `failed_attempts` est remis à `0` et un nouveau `login` relance `mfa_enrollment`. Un nouvel `mfa/enroll` ne peut jamais écraser un `UserMFA` déjà `enabled`.

### 3.6 Désactivation MFA et Réinitialisation mot de passe
- **Désactivation (`POST /api/v1/auth/mfa/disable`)** :
  - **Interdiction absolue** si `user_requires_mandatory_mfa(locked_user)` est `True` (vérifié après `User.select_for_update()` → `403 MFA_MANDATORY_CANNOT_DISABLE`).
  - **MFA volontaire uniquement** : vérifie lockout (+ reset si expiré), exige mot de passe actuel **+** code TOTP (anti-rejeu) ou `RecoveryCode` valide → `UserMFA.status = "disabled"`, effacement `secret_encrypted`, invalidation des `RecoveryCode`, rotation `session_nonce` + `logout(request)`, `AuditLog(action="auth.mfa.disabled")`, email d’alerte sécurité via Celery (`on_commit`).
- **Réinitialisation mot de passe** : `PasswordResetToken` (SHA-256, TTL 30 min, `select_for_update`), réponse anti-énumération, rotation `session_nonce` (invalidant toutes les sessions et tous les challenges Redis), email via Celery (`on_commit`).

### 3.7 Ordre canonique des verrous (anti-deadlock) et exceptions documentées
1. **Mutations sur une `Company` existante (ordre canonique global)** :
   `Company` (`id ASC`) → `User(s)` (`id ASC`) → contrôles post-verrou (`is_session_hash_valid` + relecture MFA + RBAC) → `APIKey` (`id ASC`, si concernée) → entités enfants (`UserMFA`, `RecoveryCode`, `ConsumedMFAChallenge`, `Membership`, `Role`, `APIKeyScopeAssignment`, `Invitation`, `CompanyApplication`, tokens — `id ASC`).
2. **Mutations RBAC interne (`InternalRoleAssignment`, bootstrap & recovery — aucune `Company` impliquée)** :
   `Role(code="internal_super_admin", company__isnull=True)` *(uniquement si le rôle `internal_super_admin` est concerné)* → `User(s)` (`id ASC`) → contrôles post-verrou session/MFA/RBAC → `InternalRoleAssignment` (`id ASC`) → `UserMFA`/`RecoveryCode`.
3. **Exception contrôlée — Onboarding (`create_company_onboarding`)** :
   La `Company` n’existant pas encore, la transaction verrouille d’abord `User.objects.select_for_update().get(pk=user.pk)`, puis insère la nouvelle `Company` (invisible avant `COMMIT`), ses 4 rôles système, `Membership(Owner)` et `CompanyApplication`.

### 3.8 Règles CORS, CSRF et Cookies
- **Topologie recommandée (même eTLD+1 : `https://app.sikaid.tg` ↔ `https://api.sikaid.tg`)** : hôtes same-site ⇒ `SameSite="Lax"` suffit.
- **CORS (`django-cors-headers`, `CorsMiddleware` en tête)** : `CORS_ALLOW_ALL_ORIGINS = False`, `CORS_ALLOWED_ORIGINS` explicite depuis `.env`, `CORS_ALLOW_CREDENTIALS = True`, `CORS_ALLOW_HEADERS` incluant `x-csrftoken`, `content-type`, `authorization`.
- **CSRF** : `CSRF_TRUSTED_ORIGINS` explicite depuis `.env` ; `GET /api/v1/auth/csrf` (`@ensure_csrf_cookie`) pose le cookie `csrftoken` (host-only) et renvoie `{"csrfToken": "..."}` en JSON ; `X-CSRFToken` exigé sur toutes les mutations session, sur `LoginView`/`LogoutView` (`csrf_protect`), et via `enforce_csrf(request)` dans `PreAuthCookieAuthentication`.
- **Cookies** : `sessionid` (`HttpOnly=True`, `Secure=True` prod, `SameSite="Lax"`, `SESSION_COOKIE_DOMAIN=None`), `sikaid_preauth` (`HttpOnly=True`, `Secure=True` prod, `SameSite="Lax"`, `Path="/api/v1/auth/"`, host-only), `csrftoken` (`Secure=True` prod, `SameSite="Lax"`, host-only).
- **Cross-site complet** (domaines racines différents) : nécessiterait `SameSite="None"` + `Secure=True` (déconseillé). En dev local : `http://localhost:3000` ↔ `http://localhost:8000`.

---

## 4. Séparation stricte : Dashboard / Admin Interne (Session + MFA) vs API B2B (`APIKey`)

| Aspect | Surface Dashboard Tenant | Surface Admin Interne SikaID | Surface API B2B |
|---|---|---|---|
| **Authentification DRF** | `SessionAuthentication` | `SessionAuthentication` | **`ApiKeyAuthentication` uniquement** (`Authorization: Api-Key <secret>`) |
| **Cookies & CSRF** | Oui (CSRF strict) | Oui (CSRF strict) | **Non** (aucun cookie, aucune session) |
| **MFA (`RequireMFAIfMandatory`)** | Obligatoire pour `Owner`/`Admin` (hors `closed`) | **Toujours obligatoire** | **Non applicable** (machine-à-machine) |
| **Autorisation** | `Membership` actif + `PlatformPermission(tenant)` + `Company.status` | `InternalRoleAssignment(status="active")` (+ `is_internal_staff=True`) + `PlatformPermission(internal)` | `APIKey.status` + `expires_at` + `Company.status` + `environment` + `APIKeyScope` |

Les trois surfaces sont strictement disjointes : un rôle interne ne donne jamais d’accès tenant implicite, un `Membership` ne donne jamais d’accès interne, et une `APIKey` n’accède jamais aux surfaces session.

---

## 5. RBAC Tenant, RBAC Interne (`InternalRoleAssignment`), Bootstrap, Récupération et Transfert de propriété

### 5.1 Catalogue officiel des permissions (`PlatformPermission`) et scopes (`APIKeyScope`)
- **`PlatformPermission` (`scope = "tenant"`)** :
  - `company.read`, `company.applications.manage`, `company.transfer_ownership` *(Owner exclusif)*, `company.close` *(Owner exclusif)* ;
  - `members.read`, `members.manage`, `members.assign_admin` *(Owner exclusif)*, `members.manage_owners` *(Owner exclusif)* ;
  - `roles.read`, `roles.manage` ;
  - `api_keys.read`, `api_keys.manage` ;
  - `audit_logs.read`.
- **`PlatformPermission` (`scope = "internal"`)** :
  - `internal.companies.read`, `internal.companies.validate_onboarding`, `internal.companies.approve_production`, `internal.companies.manage_status`, `internal.staff.manage`, `internal.audit.read`, `internal.support.read`.
- **`APIKeyScope` (indépendants de `PlatformPermission`)** :
  - `api_key:whoami` *(Phase 2 — `GET /api/v1/api-keys/me`)*, `verifications:create`, `verifications:read`, `webhooks:read`.

### 5.2 RBAC Tenant (entreprises clientes), Invitations et réactivation de `Membership` `removed`
- **Rôles système protégés (`is_system=True`, `is_protected=True`, `scope="tenant"`)** :
  - **`Owner`** (`code="owner"`) : toutes les permissions `tenant` (dont les 4 permissions `is_owner_exclusive=True`). Attribuable uniquement à l’onboarding ou par un `Owner` existant (multi-Owners autorisés dès `sandbox`).
  - **`Admin`** (`code="admin"`) : toutes les permissions `tenant` **hors** `is_owner_exclusive`. Attribution, rétrogradation et révocation **par un `Owner` uniquement**.
  - **`Analyst`** (`code="analyst"`) et **`Viewer`** (`code="viewer"`) : attribution par `Owner` ou `Admin` ; permissions gérées par SikaID.
- **Rôles personnalisés (`is_system=False`, `is_protected=False`, `code=None`)** : gérés par `Owner` et `Admin` (à partir de `sandbox`) sous non-escalade stricte (`permission.scope == "tenant"`, `is_active == True`, `is_owner_exclusive == False`, `requested_permissions ⊆ actor_permissions`, impossibilité pour un `Admin` de modifier son propre rôle, un rôle `is_protected=True`, un `Owner` ou un autre `Admin`).
- **Réévaluation temps réel** : aucune permission n’est cachée en session ; toute rétrogradation, révocation `Membership` ou édition de rôle personnalisé prend effet dès la requête suivante.
- **Ré-invitation d’un utilisateur ayant un `Membership` `removed`** :
  - La contrainte `uq_membership_user_company` interdit toute seconde ligne `(user, company)` dans `Membership`.
  - Lors de l’acceptation d’une invitation valide (`accept_invitation`, sous verrous `Company` → `User` → `Membership` → `Invitation`) pour un utilisateur possédant déjà un `Membership(user=user, company=company, status="removed")` :
    - La ligne `Membership` existante est **réactivée en place** : `role = invitation.role`, `status = "active"`, `removed_at = None`, `removal_reason = ""`, `joined_at = now`, `invited_by = invitation.invited_by` *(satisfait `ck_membership_removed_at_bidirectional`)* ;
    - L’invitation passe à `status = "accepted"`, `accepted_at = now`, `accepted_by = user` ;
    - Si le nouveau rôle est **`Owner` ou `Admin`** et que `UserMFA(user=user, status="enabled")` n’existe pas, **`user.session_nonce` est immédiatement tourné** dans la même transaction (déclenchant l’invalidation des sessions existantes et le parcours MFA obligatoire `mfa_enrollment` de la section 3.5) ;
    - `AuditLog(action="member.reactivated", ...)` est enregistré.
  - **Interdiction en `closed` (et `pending_validation` / `suspended`)** : toute création ou acceptation d’invitation (y compris ré-invitation) est strictement interdite sur une entreprise `closed` (`403 COMPANY_CLOSED`), ainsi qu’en `pending_validation` et `suspended` (autorisée uniquement en `sandbox` et `active`).

### 5.3 RBAC Interne (`InternalRoleAssignment`), Cycle de vie et Synchronisation `is_internal_staff`
- **Source de vérité unique (zéro divergence)** :
  - **`InternalRoleAssignment` est l’unique source de vérité autoritaire** du statut interne d’un utilisateur.
  - **`User.is_internal_staff`** est une **projection booléenne synchronisée atomiquement** dans la même transaction PostgreSQL par les services du cycle de vie interne (et par `bootstrap_internal_super_admin` / `recover_internal_super_admin`), obéissant à l’invariant strict :
    `user.is_internal_staff == InternalRoleAssignment.objects.filter(user=user, status="active").exists()`
  - Toute modification directe de `user.is_internal_staff` en dehors de ces services/commandes est interdite.
- **Unicité et historique** : au plus **un seul `InternalRoleAssignment` non révoqué** (`status in ("active", "suspended")`) par utilisateur (`uq_non_revoked_internal_role_per_user`) ; les affectations `revoked` restent conservées pour l’audit historique.
- **Rôles internes protégés (`scope="internal"`, `company=None`, `is_system=True`, `is_protected=True`)** :
  - **`internal_super_admin`** : toutes les permissions `internal` (seul détenteur de `internal.staff.manage`). Protection permanente du dernier `internal_super_admin` actif.
  - **`internal_compliance_reviewer`** : `internal.companies.read`, `internal.companies.validate_onboarding`, `internal.companies.approve_production`, `internal.audit.read`.
  - **`internal_support`** : `internal.companies.read`, `internal.audit.read`, `internal.support.read` (lecture seule).
- **Opérations du cycle de vie interne** *(toutes exigent : acteur avec `InternalRoleAssignment(status="active")` détenant `internal.staff.manage` + MFA vérifié, **`actor.id != target.id`**, `role.scope == "internal"`, non-escalade, verrous `Role(internal_super_admin)` si impacté → `User(s) id ASC` → revalidation post-verrou → `InternalRoleAssignment id ASC`)* :
  1. **`assign_internal_role(actor, target, role)`** : exige `target.is_active`, `target.is_email_verified`, aucun `InternalRoleAssignment` `active`/`suspended` (`409` sinon). Crée `InternalRoleAssignment(status="active", assigned_by=actor)`, synchronise **`target.is_internal_staff = True`**, **tourne `target.session_nonce = uuid.uuid4()`**, enregistre `AuditLog(action="internal.role.assigned")`.
  2. **`change_internal_role(actor, target, new_role)`** : exige `assignment` courant `active` avec `new_role.id != assignment.role_id`. Si l’ancien rôle est `internal_super_admin`, vérifie qu’il reste ≥ 1 autre `internal_super_admin` actif (`409 LAST_INTERNAL_SUPER_ADMIN`). Passe l’ancien `assignment` à `status="revoked"`, `revoked_at=now`, `revoked_by=actor`, crée un **nouvel** `InternalRoleAssignment(user=target, role=new_role, status="active", assigned_by=actor)`, maintient `target.is_internal_staff = True`, **tourne `target.session_nonce = uuid.uuid4()`**, enregistre `AuditLog(action="internal.role.changed")`.
  3. **`suspend_internal_role(actor, target, reason)`** : exige `assignment` courant `active`. Si `internal_super_admin`, vérifie ≥ 1 autre actif (`409 LAST_INTERNAL_SUPER_ADMIN`). Passe `assignment.status = "suspended"`, `suspended_at = now`, `suspended_by = actor`, synchronise **`target.is_internal_staff = False`**, **tourne `target.session_nonce = uuid.uuid4()`**, enregistre `AuditLog(action="internal.role.suspended")`.
  4. **`reactivate_internal_role(actor, target)`** : exige `target.is_active` et `assignment` courant `suspended`. Passe `assignment.status = "active"`, `suspended_at = None`, `suspended_by = None`, synchronise **`target.is_internal_staff = True`**, **tourne `target.session_nonce = uuid.uuid4()`**, enregistre `AuditLog(action="internal.role.reactivated")`.
  5. **`revoke_internal_role(actor, target, reason)`** : exige `assignment` courant `active` ou `suspended`. Si `active` et `internal_super_admin`, vérifie ≥ 1 autre actif (`409 LAST_INTERNAL_SUPER_ADMIN`). Passe `assignment.status = "revoked"`, `revoked_at = now`, `revoked_by = actor`, synchronise **`target.is_internal_staff = False`**, **tourne `target.session_nonce = uuid.uuid4()`**, enregistre `AuditLog(action="internal.role.revoked")`.
- **Conditions cumulatives d’accès à `/api/v1/internal/...`** : (1) session valide (8 h / 30 min), (2) `user.is_active == True`, (3) `InternalRoleAssignment(user=user, status="active")` présent (et `user.is_internal_staff == True`), (4) `UserMFA.status == "enabled"` et `session["mfa_verified_at"]`, (5) détention de la `PlatformPermission(scope="internal")` requise.

### 5.4 Bootstrap du premier `internal_super_admin` et procédure exceptionnelle de récupération (*break-glass*)

#### A. Bootstrap initial one-shot (`bootstrap_internal_super_admin`)
- **Mécanisme** : commande CLI Django **`python manage.py bootstrap_internal_super_admin`** (dans `apps/companies/management/commands/bootstrap_internal_super_admin.py` — respecte le DAG `companies ──► users, audit_logs`). **Strictement aucun endpoint HTTP/API**.
- **Prérequis** : migrations appliquées + seed idempotent des `PlatformPermission` et des 3 rôles internes protégés exécuté.
- **Récupération sécurisée du mot de passe** : saisie interactive masquée (`getpass.getpass()`, double confirmation) ou mode non-interactif (`--password-stdin` ou `--password-env <VAR>`), **jamais d’argument CLI `--password`**.
- **Séquence transactionnelle atomique (`with transaction.atomic():`)** :
  1. Verrouille `super_admin_role = Role.objects.select_for_update().get(code="internal_super_admin", scope="internal", company__isnull=True)`.
  2. **Protection one-shot permanente** : si `InternalRoleAssignment.objects.filter(role=super_admin_role).exists()` (actif, suspendu ou révoqué) → **refus immédiat (`CommandError`, exit code non nul)**.
  3. **Séparation compte interne / client** : normalise `normalized_email = email.strip().lower()` ; si un `User` existe déjà avec cet email → refus immédiat.
  4. **Validation et hashage Argon2id explicite** : instancie `user = User(email=normalized_email, is_active=True, is_email_verified=True, is_internal_staff=True, is_staff=False, is_superuser=False)`, valide via `validate_password(raw_password, user=user)`, appelle explicitement **`user.set_password(raw_password)`** (hash **`Argon2id`**), appelle `user.save()`, puis libère `del raw_password` (**aucun stockage en clair, aucun affichage `stdout`/`stderr`, aucune journalisation**).
  5. Crée `InternalRoleAssignment(user=user, role=super_admin_role, status="active", assigned_by=None)`.
  6. Insère `AuditLog(actor_type="system", action="internal.super_admin.bootstrapped", target_type="user", target_id=user.id, outcome="success", metadata={"role_code": "internal_super_admin", "source": "management_command"})`.
- **MFA obligatoire au 1er login** : aucune session Django n’est créée à la première connexion (`POST /api/v1/auth/login`) ; un challenge `mfa_enrollment` est émis et l’accès à `/api/v1/internal/...` reste bloqué jusqu’à complétion de `mfa/enroll` + `mfa/confirm`.
- **Bonne pratique gouvernance** : nommer un 2ᵉ `internal_super_admin` via `assign_internal_role` dès la mise en service.

#### B. Procédure exceptionnelle de récupération (*break-glass* : `recover_internal_super_admin`)
Si le compte `internal_super_admin` initial (ou le dernier `internal_super_admin` actif) devient inutilisable, **`bootstrap_internal_super_admin` reste définitivement verrouillé** ; la reprise s’effectue exclusivement via la commande opérationnelle dédiée **`python manage.py recover_internal_super_admin`** (strictement hors API publique).
- **Verrous de contrôle préalables obligatoires (cumulatifs)** :
  1. Variable d’environnement éphémère **`SIKAID_BREAK_GLASS_ENABLED=true`** (absente/`false` par défaut, retirée immédiatement après intervention) ;
  2. Paramètres d’audit obligatoires non vides : **`--incident-ref <TICKET_ID>`** et **`--reason <MOTIF>`** ;
  3. Précondition : le bootstrap initial doit avoir déjà eu lieu (`InternalRoleAssignment.objects.filter(role=super_admin_role).exists()` est `True`).
- **Deux modes contrôlés (mutuellement exclusifs, atomiques sous verrous `Role(internal_super_admin)` → `User(s) id ASC` → `InternalRoleAssignment` → `UserMFA`/`RecoveryCode`)** :
  1. **Mode `reset-mfa`** (`--mode reset-mfa --email <email>`) : vérifie `InternalRoleAssignment(role=super_admin_role, status="active")`, désactive `UserMFA` (`status="disabled"`, efface `secret_encrypted`, remet `failed_attempts=0`, `locked_until=None`), invalide les `RecoveryCode`, **tourne `user.session_nonce`**, écrit `AuditLog(action="internal.super_admin.mfa_recovery_reset")` avec `incident_ref`/`reason`/`os_operator`. Force `mfa_enrollment` au login suivant.
  2. **Mode `replace-admin`** (`--mode replace-admin --new-email <new_email> [--revoke-email <old_email>] [--deactivate-old]`) : récupère le mot de passe de façon sécurisée (`getpass`/`--password-stdin`/`--password-env`), refuse tout email existant, valide + **`new_user.set_password(raw_password)`** (Argon2id) + sauvegarde + `del raw_password` sans log, crée `InternalRoleAssignment(user=new_user, role=super_admin_role, status="active")` **en premier**, puis si `--revoke-email` est fourni révoque l’ancien (`status="revoked"`, `is_internal_staff=False`, `session_nonce` tourné, `is_active=False` si `--deactivate-old`), et écrit `AuditLog(action="internal.super_admin.recovered")`. Force `mfa_enrollment` au 1er login du nouveau compte.

### 5.5 Protection du dernier `Owner` & Transfert de propriété (`transfer_ownership`)
- **Règles d’éligibilité strictes** :
  - **Interdit vers soi-même** (`target_membership.user_id == actor_membership.user_id` → `400`).
  - **Statut `Company`** : autorisé uniquement en `sandbox` et `active` (**interdit** en `pending_validation`, `suspended`, `closed` → `403`).
  - **Acteur** : `actor_membership` actif dans `company`, `role.code == "owner"`, session valide et MFA vérifié (revalidés après verrous).
  - **Destinataire (`target_membership`)** : appartient à la **même `company`**, `status == "active"`, `target_user.is_active == True`, `target_user.is_email_verified == True`, et **`target_membership.role.code != "owner"`** (**`409 TARGET_ALREADY_OWNER`** sinon). Tout rôle non-Owner (`Admin`, `Analyst`, `Viewer`, rôle personnalisé) est éligible.
  - **`downgrade_role` (nouveau rôle de l’ex-Owner)** : défaut = rôle système `Admin` de `company` ; si fourni, doit appartenir à la **même `company`**, `scope == "tenant"`, et **`code != "owner"`**.
- **Séquence transactionnelle (`with transaction.atomic():`)** :
  1. Verrou `Company` (`select_for_update()`).
  2. Verrous `User` : `[actor_user_id, target_user_id]` triés **`id ASC`**.
  3. Revalidation post-verrou session + MFA sur `actor_user` et éligibilité `target_user`.
  4. Verrous `Membership` : `[actor_membership_id, target_membership_id]` (`company=company`) triés **`id ASC`**.
  5. Revalidation des statuts/rôles des deux `Membership` et de `downgrade_role`.
  6. **Écriture ordonnée (jamais 0 `Owner`)** : Étape A (`target_membership.role = owner_role`), Étape B (`actor_membership.role = downgrade_role`), Étape C (si `UserMFA(user=target_user, status="enabled")` absent → `target_user.session_nonce = uuid.uuid4()`), Étape D (`AuditLog(action="company.ownership_transferred")`). Échec avant `COMMIT` → rollback intégral.

---

## 6. Authentification Login (`POST /api/v1/auth/login`)

Endpoint public protégé par CSRF (`csrf_protect`) et soumis à un throttling strict (IP + email normalisé `strip().lower()`). Toutes les décisions ci-dessous sont évaluées en base PostgreSQL à chaque connexion :

| Cas | Condition | Session Django créée ? | Cookie / Challenge | Réponse HTTP & suite du parcours |
|---|---|---|---|---|
| **1. Mot de passe invalide** *(ou email inexistant / compte `is_active=False`)* | Échec `check_password` (vérification sur faux hash Argon2id si email inconnu pour temps constant) | **NON** | Aucun | **`401 INVALID_CREDENTIALS`** (message générique anti-énumération) + throttling + `AuditLog(outcome="failure")` ; l’`AuditLog` d’un login échoué ne stocke jamais l’email brut ni le mot de passe (hash SHA-256 de l’email normalisé uniquement). |
| **2. Mot de passe valide + MFA `enabled`** | `UserMFA(user=user, status="enabled")` existe *(qu’il soit obligatoire ou volontaire)* | **NON** (`login()` non appelé) | Challenge Redis **`purpose="mfa_verify"`** (TTL **300 s**, lié à `user.session_nonce`) + cookie `sikaid_preauth` (`HttpOnly`, `Secure` prod, `SameSite="Lax"`, `Path="/api/v1/auth/"`) | **`200 OK`** (`next_step: "mfa_verification_required"`). Session Django ouverte (avec `mfa_verified_at`) **uniquement** après validation dans `POST /api/v1/auth/mfa/verify`. *(Si Redis indisponible → `503 SERVICE_UNAVAILABLE`, fail-closed.)* |
| **3. Mot de passe valide + MFA obligatoire + MFA non `enabled`** | `user_requires_mandatory_mfa(user) == True` et aucun `UserMFA(status="enabled")` | **NON** (`login()` non appelé) | Challenge Redis **`purpose="mfa_enrollment"`** (TTL **600 s**, lié à `user.session_nonce`) + cookie `sikaid_preauth` | **`200 OK`** (`next_step: "mfa_enrollment_required"`). Session Django ouverte (avec `mfa_verified_at`) **uniquement** après `mfa/enroll` → `mfa/confirm`. *(Si Redis indisponible → `503 SERVICE_UNAVAILABLE`, fail-closed.)* |
| **4. Mot de passe valide + pas de MFA actif et MFA non obligatoire** | Aucun `UserMFA(status="enabled")` ET `user_requires_mandatory_mfa(user) == False` | **OUI** (`open_authenticated_session(..., mfa_verified=False)`) | Cookie `sessionid` (**sans `mfa_verified_at`**) | **`200 OK`** (`next_step: "authenticated"`). Session valide 8 h absolues / 30 min d’inactivité ; `RequireMFAIfMandatory` ne s’applique que si `user_requires_mandatory_mfa(user) == True`. |

- **Articulation explicite avec le « Cas 2 » de l’onboarding (section 7.1)** : dans le flux nominal, parce que `POST /api/v1/auth/login` impose toujours `mfa_verify` dès que `UserMFA(status="enabled")` existe, que l’activation volontaire `mfa/confirm` tourne `session_nonce` et conserve la session courante en y posant `mfa_verified_at`, le « Cas 2 » de l’onboarding (`has_enabled_mfa=True` sans `mfa_verified_at` en session) **ne peut survenir que dans des situations anormales** (session antérieure à une activation MFA non invalidée ou incohérence d’état). Il est néanmoins explicitement traité en section 7.1 par **défense en profondeur**.

---

## 7. Onboarding, MFA post-création, cycle de vie `Company`, fermeture et droits Dashboard

### 7.1 Parcours d’onboarding et gestion exacte du MFA (y compris panne Redis)
1. **[PUBLIC, throttlé]** `POST /api/v1/auth/register` → `User(is_email_verified=False)` + `EmailVerificationToken` (SHA-256, TTL 24 h) via Celery (`on_commit`).
2. **[PUBLIC]** `POST /api/v1/auth/verify-email` → `is_email_verified = True`.
3. **[PUBLIC + CSRF]** `POST /api/v1/auth/login` → suit strictement les 4 cas de la section 6.
4. **[AUTH + `is_email_verified=True`]** `POST /api/v1/onboarding/applications` :
   - **Règle de défense en profondeur** : le backend vérifie explicitement **les deux** conditions (`has_enabled_mfa` en base ET `isinstance(request.session.get("mfa_verified_at"), int)` en session).
   - **Phase A — Transaction PostgreSQL atomique (`with transaction.atomic():`)** :
     - Verrouille `User.objects.select_for_update().get(pk=request.user.pk)`.
     - Revalide post-verrou : `locked_user.is_active`, `locked_user.is_email_verified`, `is_session_hash_valid(locked_user, session_hash)`.
     - Crée `Company(status="pending_validation")` + 4 rôles système (`owner`, `admin`, `analyst`, `viewer`) + `Membership(user=locked_user, company=company, role=owner_role, status="active")` + `CompanyApplication(application_type="onboarding", status="submitted")`.
     - Évalue `has_enabled_mfa = UserMFA.objects.filter(user=locked_user, status="enabled").exists()` et `session_has_mfa = isinstance(request.session.get("mfa_verified_at"), int)`.
     - **Si `not (has_enabled_mfa and session_has_mfa)`** : **tourne immédiatement `locked_user.session_nonce = uuid.uuid4()`** et sauvegarde *(invalide dès le `COMMIT` toute session non vérifiée MFA)*.
     - Enregistre `AuditLog(action="company.onboarding_submitted", ...)` → **`COMMIT` PostgreSQL.**
   - **Phase B — Traitement post-commit des 3 cas** :

     | Cas | État détecté | Session courante | Challenge Redis créé post-commit | Réponse HTTP nominale | En cas de panne Redis post-commit (`RedisError`) | Ouverture de session MFA & reprise sans blocage |
     |---|---|---|---|---|---|---|
     | **Cas 1** | `has_enabled_mfa=True` **ET** `session_has_mfa=True` | Conservée intacte (`sessionid` inchangé) | Aucun | **`201 Created`** : `{company_id, application_id, status: "pending_validation", next_step: "awaiting_validation", mfa_challenge_started: false}` | N/A | Accès immédiat au suivi de la demande `pending_validation`. |
     | **Cas 2** *(défense en profondeur — situation anormale uniquement, cf. §6)* | `has_enabled_mfa=True` **ET** `session_has_mfa=False` | Purgée via `logout(request)` (`sessionid` supprimé + `session_nonce` déjà tourné) | **`purpose="mfa_verify"`** (TTL **300 s**, lié au nouveau `session_nonce`) + cookie `sikaid_preauth` | **`201 Created`** : `{company_id, application_id, status: "pending_validation", next_step: "mfa_verification_required", mfa_challenge_started: true}` | **`201 Created`** : `{..., next_step: "relogin_for_mfa_verification", mfa_challenge_started: false}` ; aucun cookie `sikaid_preauth` ; log `WARNING` | Nominal : `POST /api/v1/auth/mfa/verify` → session MFA ouverte. Panne / abandon / expiration : reconnexion via `login` → `mfa_verify` → session MFA ouverte. |
     | **Cas 3** | `has_enabled_mfa=False` | Purgée via `logout(request)` (`sessionid` supprimé + `session_nonce` déjà tourné) | **`purpose="mfa_enrollment"`** (TTL **600 s**, lié au nouveau `session_nonce`) + cookie `sikaid_preauth` | **`201 Created`** : `{company_id, application_id, status: "pending_validation", next_step: "mfa_enrollment_required", mfa_challenge_started: true}` | **`201 Created`** : `{..., next_step: "relogin_for_mfa_enrollment", mfa_challenge_started: false}` ; aucun cookie `sikaid_preauth` ; log `WARNING` | Nominal : `mfa/enroll` → `mfa/confirm` → session MFA ouverte. Panne / abandon / expiration : reconnexion via `login` → `mfa_enrollment` → `mfa/enroll` → `mfa/confirm` → session MFA ouverte. |

5. **[INTERNE SikaID : `internal.companies.validate_onboarding`]** : approbation `CompanyApplication(onboarding)` → `Company.status` passe `pending_validation` → `sandbox` + email Celery (`on_commit`), débloquant équipe, co-Owners, transfert de propriété, rôles personnalisés et clés `sk_test_*`.
6. **[INTERNE SikaID : `internal.companies.approve_production`]** : approbation `CompanyApplication(production_upgrade)` → `Company.status` passe `sandbox` → `active` (débloque clés `sk_live_*`).

### 7.2 Fermeture d’entreprise (`close_company`), transitions et droits Dashboard
- **`close_company`** *(autorisée à `Owner` [`company.close`] ou `internal_super_admin` [`internal.companies.manage_status`])* :
  - Sous `with transaction.atomic():` (verrous `Company` → `User` → `APIKey` → `Membership`/`Invitation`) :
    1. `company.status = "closed"`, `company.closed_at = now`, `company.closed_by = actor`.
    2. Tous les `Membership` (`active`/`suspended`) passent atomiquement à **`status = "removed"`**, `removed_at = now`, `removal_reason = "company_closed"`.
    3. Toutes les `Invitation(status="pending")` passent à `status = "revoked"`.
    4. Toutes les `APIKey(status="active")` passent à `status = "revoked"`, `revoked_at = now`, `revoked_by = actor`.
    5. `AuditLog(action="company.closed")`.
  - **Effet sur `user_requires_mandatory_mfa()`** : entreprise fermée exclue (`company__status="closed"` et `Membership` passés à `removed`), sans affecter d’autres entreprises ou un rôle interne actif.
  - **Accès résiduel** : nul côté client (`403 COMPANY_CLOSED`, y compris toute ré-invitation), lecture seule réservée à l’interne SikaID.
- **Transitions autorisées** :
  - `CompanyApplication` (`1..N`, ≤ 1 ouverte par `Company`) : `draft` → `submitted`/`withdrawn` ; `submitted` → `under_review`/`withdrawn` ; `under_review` → `changes_requested`/`approved`/`rejected` ; `changes_requested` → `submitted`/`withdrawn`.
  - `Company` : `pending_validation` → `sandbox`/`closed` ; `sandbox` → `active`/`suspended`/`closed` ; `active` → `suspended`/`closed` ; `suspended` → `sandbox`/`active`/`closed` ; `closed` terminal.
- **Droits Dashboard par statut `Company`** :
  - `pending_validation` : uniquement le `Owner` fondateur (profil, suivi/correction `CompanyApplication`, lecture `AuditLog`) ; interdits (`403`) : transfert de propriété, équipe, invitations, rôles personnalisés et toute clé API.
  - `sandbox` : complet selon RBAC + clés `sk_test_*` uniquement ; `sk_live_*` interdites.
  - `active` : complet (`sk_test_*` et `sk_live_*`).
  - `suspended` : lecture seule dashboard ; création et rotation de clés API interdites, **révocation d’urgence d’une clé existante autorisée exclusivement au `Owner`** ; toute requête API B2B rejetée (`403`).
  - `closed` : accès dashboard et API totalement fermés (`403`).

---

## 8. Clés API B2B (`apps/api_keys`) : préfixes, expiration, rotation, grâce 0, `pepper_version` et concurrence

- **Mapping explicite `environment` → préfixe de clé** :
  - `environment == "sandbox"` → préfixe **`sk_test_`** (`sk_test_<12 chars>_<32 bytes urlsafe>`)
  - `environment == "live"` → préfixe **`sk_live_`** (`sk_live_<12 chars>_<32 bytes urlsafe>`)
  - ≥ 48 bits d’entropie sur l’identifiant de préfixe (collisions gérées par boucle bornée max 5 essais avec `savepoint` sur `uq_api_key_prefix`), ≥ 256 bits sur le secret.
- **Politique d’expiration et cohérence applicatif ↔ PostgreSQL (sans `NOW()`)** :
  - `sandbox` : obligatoire (`null=False`), **90 j défaut / 90 j max** ; `live` : obligatoire (`null=False`), **365 j défaut / 365 j max** ; rotation anticipée autorisée.
  - Services métier : utilisent un même instant `now = timezone.now()` pour `created_at` et le calcul de `expires_at`, valident `now < requested_expires_at <= now + timedelta(days=max_ttl_days)`, rejettent la fourniture simultanée de `ttl_days` et `expires_at` (`400 CONFLICTING_EXPIRATION_PARAMETERS`), et contrôlent dynamiquement `expires_at > timezone.now()` à chaque requête B2B et avant toute rotation.
  - PostgreSQL : garantit `expires_at NOT NULL`, `environment ∈ {sandbox, live}`, `status ∈ {active, revoked, expired}`, `expires_at > created_at`, `expires_at <= created_at + interval ('90 days' | '365 days')`, `default_ttl_days` borné par environnement, et cohérence bidirectionnelle `status == "revoked" ⇔ revoked_at IS NOT NULL` (et `status != "revoked" ⇒ revoked_at IS NULL AND revoked_by IS NULL`).
- **`pepper_version` et confidentialité** :
  - `HMAC-SHA256(API_KEY_PEPPERS[pepper_version], raw_key)` avec rotation du pepper sans coupure.
  - `raw_key` retourné **une seule fois** dans la réponse `201 Created` (`Cache-Control: no-store`, `Pragma: no-cache`), jamais persisté en clair ni journalisé.
- **Règles complètes de rotation (`rotate_api_key`) — expiration et période de grâce** :
  - Ordre des verrous : `Company` → `User` → contrôles session/MFA/RBAC → `APIKey` → `APIKeyScopeAssignment`.
  - Préconditions : `company.status == "active"` (`sandbox`/`live`) ou `company.status == "sandbox"` (`sandbox`) — **interdite en `pending_validation`, `suspended`, `closed`** ; `old_key.status == "active"` et `old_key.expires_at > now` (sinon `409 API_KEY_ALREADY_INACTIVE`) ; `grace_period_hours` entier dans **`[0, 168]`** (défaut **`24`**, refus `400` hors borne).
  - **Matrice d’expiration de `new_key` (exclusion mutuelle stricte)** :
    1. **`new_ttl_days` ET `new_expires_at` fournis simultanément** → **`400 CONFLICTING_EXPIRATION_PARAMETERS`**.
    2. **Aucun des deux** → `new_key.default_ttl_days = old_key.default_ttl_days` ; `new_key.expires_at = now + timedelta(days=new_key.default_ttl_days)`.
    3. **Uniquement `new_ttl_days`** (`1 <= new_ttl_days <= max_ttl_days`) → nouvelle politique future : `new_key.default_ttl_days = new_ttl_days` ; `new_key.expires_at = now + timedelta(days=new_ttl_days)`.
    4. **Uniquement `new_expires_at`** (`now < new_expires_at <= now + timedelta(days=max_ttl_days)`) → surcharge ponctuelle : `new_key.expires_at = new_expires_at` ; conserve `new_key.default_ttl_days = old_key.default_ttl_days`.
  - **Traitement temporel de `old_key` selon `grace_period_hours`** :
    - **`grace_period_hours == 0`** : `old_key.status = "revoked"`, `old_key.revoked_at = now`, `old_key.revoked_by = actor`, et **`old_key.expires_at` reste inchangé** (zéro violation `ck_api_key_expires_after_created` même juste après création).
    - **`1 <= grace_period_hours <= 168`** : `old_key.status` reste `"active"` (`revoked_at = None`, `revoked_by = None`) et `old_key.expires_at = min(old_key.expires_at, now + timedelta(hours=grace_period_hours))`.
  - Copie atomique des `APIKeyScopeAssignment`, `rotated_from = old_key`, `AuditLog(action="api_key.rotated")`, rollback complet en cas d’échec.
- **Création (`create_api_key`), Révocation (`revoke_api_key`) et Concurrence** :
  - `create_api_key` : `sandbox` (`sk_test_*`) ou `active` (`sk_test_*`/`sk_live_*`).
  - `revoke_api_key` : détenteurs de `api_keys.manage` en `sandbox`/`active`, et **exclusivement `Owner` en `suspended`** (urgence) ; refusée en `pending_validation`/`closed` (`403`) ; refusée si `status != "active"` ou `expires_at <= now` (**`409 API_KEY_ALREADY_INACTIVE`**).
  - Batch d’expiration : `APIKey.objects.select_for_update(skip_locked=True).filter(status="active", expires_at__lte=now)`. Cloisonnement `(company, environment)` dérivé côté serveur uniquement.

---

## 9. `AuditLog` — Append-only, Immutabilité, Privilèges PostgreSQL et Environnement de test

- **Distinction conceptuelle** :
  - **Append-only** : uniquement `INSERT` ; `UPDATE`, `DELETE`, `TRUNCATE` interdits.
  - **Immutabilité des entrées existantes** : aucune altération ni suppression possible par l’application.
  - **Compromission du runtime (`sikaid_app`)** : ne peut ni modifier, ni supprimer, ni tronquer les logs existants, **mais** peut insérer de faux logs ou omettre d’en émettre pour ses actions futures ; un accès `sikaid_migrator`, `postgres` (`SUPERUSER`) ou `root` hôte peut outrepasser triggers et privilèges (Phase 11 : WORM/SIEM, chaînage cryptographique, `pgaudit`).
- **Privilèges PostgreSQL — Staging / Production vs Tests** :
  - `REVOKE ALL ON DATABASE sikaid FROM PUBLIC; REVOKE ALL ON SCHEMA public FROM PUBLIC;`
  - **`sikaid_migrator`** (`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`) : propriétaire du schéma `public` et des objets ; `ALTER DEFAULT PRIVILEGES FOR ROLE sikaid_migrator IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sikaid_app;` et `GRANT USAGE, SELECT ON SEQUENCES TO sikaid_app;`.
  - **`sikaid_app`** (`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`) : `CONNECT` sur base, **`USAGE` uniquement** sur schéma, `USAGE, SELECT` sur toutes les séquences, `SELECT/INSERT/UPDATE/DELETE` sur `django_session`, `django_content_type`, `auth_*` et tables métier, **`SELECT` uniquement sur `django_migrations`**, et **`SELECT, INSERT` uniquement sur `audit_logs_auditlog`** (`REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER`).
  - **Rôle dédié aux tests (`sikaid_test`) — strictement distinct de staging/production** : parce que `sikaid_migrator` et `sikaid_app` sont `NOCREATEDB`, l’exécution de la suite Pytest / Django sur PostgreSQL 16 (qui crée et supprime une base éphémère `test_sikaid`) utilise un rôle dédié **`sikaid_test`** (`LOGIN NOSUPERUSER CREATEDB NOCREATEROLE`), provisionné **exclusivement** en environnement de développement/CI (jamais créé en staging ni en production).
  - **Tests de privilèges `sikaid_app`** : la suite tournant sous `sikaid_test`, les tests vérifiant les privilèges réels de `sikaid_app` ouvrent une **seconde connexion PostgreSQL dédiée en tant que `sikaid_app`**, hors pool Django, directement via `psycopg` avec ses propres identifiants de test.
- **Triggers `AuditLog`, `TRUNCATE` et compatibilité des tests `transaction=True`** :
  - **Constat PostgreSQL 16** : les tests de concurrence (`@pytest.mark.django_db(transaction=True)` / `TransactionTestCase`) nettoient la base via la commande `flush`, qui exécute `TRUNCATE ... RESTART IDENTITY CASCADE` sur toutes les tables — y compris `audit_logs_auditlog`. Or en PostgreSQL, **même un `SUPERUSER` ou le propriétaire de la table ne contourne pas un trigger `BEFORE TRUNCATE`** : sans mécanisme dédié, tout test `transaction=True` échoue au teardown.
  - **Contournement strictement réservé au rôle de test (`ALTER ROLE sikaid_test`)** :
    - Le trigger `BEFORE UPDATE OR DELETE FOR EACH ROW` rejette **inconditionnellement** toute modification ou suppression (zéro contournement).
    - Le trigger `BEFORE TRUNCATE FOR EACH STATEMENT` consulte un paramètre de session personnalisé non défini par défaut :
      ```sql
      CREATE OR REPLACE FUNCTION prevent_audit_log_truncate()
      RETURNS trigger AS $$
      BEGIN
          IF current_setting('sikaid.allow_audit_truncate', true) = 'on' THEN
              RETURN NULL;  -- autorise le TRUNCATE uniquement pour le flush sous sikaid_test
          END IF;
          RAISE EXCEPTION 'TRUNCATE is forbidden on audit_logs tables';
      END;
      $$ LANGUAGE plpgsql;
      ```
    - **Activation uniquement au niveau du rôle de test** : le script de provisionnement de test exécute **`ALTER ROLE sikaid_test SET sikaid.allow_audit_truncate = 'on';`** *(appliqué exclusivement à `sikaid_test`, jamais à `sikaid_app`, jamais à `sikaid_migrator`, et jamais en staging/production)*. Le `TRUNCATE` exécuté par Django `flush` fonctionne ainsi sans bricolage de transaction.
    - **Sécurité en staging / production** : `sikaid.allow_audit_truncate` n’est jamais configuré sur aucun rôle de staging/production, et surtout **`sikaid_app` ne possède pas le privilège `TRUNCATE`** (`REVOKE TRUNCATE`) — PostgreSQL bloque toute tentative de `TRUNCATE` par `sikaid_app` au niveau des privilèges **avant même l’exécution du trigger**, même si `sikaid_app` exécutait `SET sikaid.allow_audit_truncate = 'on'`.
    - **Preuve en test CI** : le test vérifiant le rejet du `TRUNCATE` sans paramètre exécute explicitement `RESET sikaid.allow_audit_truncate;` (ou `SET sikaid.allow_audit_truncate = 'off';`) dans sa session avant de tenter le `TRUNCATE`, vérifie le rejet par le trigger, puis restaure la valeur en bloc `finally`.
  - **Futures tables/partitions d’audit** : chaque migration créant une table d’audit inclut obligatoirement dans `migrations.RunSQL` (`connection.vendor == "postgresql"`) les triggers `BEFORE UPDATE OR DELETE` + `BEFORE TRUNCATE` **et** un bloc `DO $$ ... $$` révoquant `UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER` pour `sikaid_app` et `PUBLIC`. Un test CI inspecte `information_schema.role_table_grants` et `pg_trigger` sur toutes les tables `audit_logs_*`.
- **Validation des UUID par `record_audit_event(...)`** : `Protocol` `PersistedEntity` (`.id: uuid.UUID`, `_state.adding is False`), `CheckConstraint` PostgreSQL acteur, `TextChoices` stricts et filtrage récursif des clés sensibles dans `metadata`.

---

## 10. Isolation multi-tenant & Graphe des applications Django

- **Isolation PostgreSQL** : `CheckConstraint` sur `Role`, `UNIQUE (id, company_id)` et `UNIQUE (id, scope)` sur `Role`, `UNIQUE (id, scope)` sur `PlatformPermission`, et les 5 FK composites SQL documentées en section 2.5.
- **Graphe des applications** (convention : **`A ──► B`** signifie **« A dépend de B »**) :
  - *Modèles et migrations applicatives* :
    ```text
    apps.api_keys   ──► apps.companies ──► apps.users ──► apps.common
    apps.api_keys   ──► apps.users, apps.common
    apps.companies  ──► apps.common
    apps.audit_logs ──► apps.common   (0 FK vers users, companies, api_keys)
    ```
  - *Services et imports Python runtime* :
    ```text
    config/auth_wiring.py  ──► apps.users, apps.companies  (injection mfa_required_checker au niveau projet)
    apps.api_keys          ──► apps.companies, apps.users, apps.audit_logs, apps.common
    apps.companies         ──► apps.users, apps.audit_logs, apps.common   (inclut bootstrap & recovery CLI)
    apps.users             ──► apps.audit_logs, apps.common
    apps.audit_logs        ──► apps.common   (0 import runtime vers users, companies, api_keys)
    apps.common            ──► (aucune app locale)
    ```
  - DAG strict, **zéro cycle** en migrations comme en imports Python.

---

## 11. Graphe réel des migrations Django 5.2, Stratégie de Seed, Volume Phase 1 et Plan de tests

- **Graphe global réel des migrations Django 5.2 sur base vierge** :
  1. `contenttypes.0001_initial` → `0002`
  2. `auth.0001_initial` → `0012` *(ne crée PAS `auth_user` grâce à `AUTH_USER_MODEL = "users.User"`)*
  3. `sessions.0001_initial`
  4. **`users.0001_initial`** *(contient `User`, `UserMFA`, `ConsumedMFAChallenge`, `RecoveryCode`, `PasswordResetToken`, `EmailVerificationToken` ; précède toutes les migrations applicatives dépendant de `AUTH_USER_MODEL`)*
  5. `audit_logs.0001_initial` *(+ triggers PostgreSQL `BEFORE UPDATE/DELETE` et `BEFORE TRUNCATE` avec garde-fou `sikaid.allow_audit_truncate` + `REVOKE`)*
  6. `companies.0001_initial` *(dépend de `users.0001_initial` ; inclut `InternalRoleAssignment` + les 5 FK composites SQL avec `ON DELETE NO ACTION`/`RESTRICT`/`CASCADE`)*
  7. `api_keys.0001_initial` *(dépend de `companies.0001_initial` et `users.0001_initial`)*
  8. **Migrations de données de seed** (`companies.0002_seed_rbac` et `api_keys.0002_seed_scopes`).
- **Stratégie de seed (survie au `flush` des tests `transaction=True`)** :
  - Les référentiels **`PlatformPermission`** (`tenant` + `internal`), les **3 rôles internes protégés** (`internal_super_admin`, `internal_compliance_reviewer`, `internal_support`) et les **`APIKeyScope`** sont initialisés par une **fonction idempotente unique** par domaine (`seed_rbac_reference_data()` dans `apps/companies/services/seed.py`, `seed_api_key_scopes()` dans `apps/api_keys/services/seed.py`, basées sur `update_or_create` / `get_or_create`).
  - Ces fonctions sont invoquées à la fois :
    1. Par la **migration de données** initiale (garantit une base immédiatement exploitable après `manage.py migrate` en dev/staging/prod) ;
    2. Par un récepteur du signal **`post_migrate`** (enregistré dans `AppConfig.ready()`), que Django `flush` redéclenche après `TRUNCATE` ;
    3. Par sécurité supplémentaire en suite de tests, par une **fixture pytest `autouse` (`scope="function"`)** qui appelle `seed_rbac_reference_data()` et `seed_api_key_scopes()` après chaque test `transaction=True` afin de garantir la disponibilité permanente des référentiels.
- **Volume PostgreSQL local Phase 1 (`sikaid_postgres_data`)** : contient les 15 migrations par défaut avec `auth.User` (0 donnée métier) → réinitialisation contrôlée unique (`docker compose down -v` puis `up -d` + `migrate`) **uniquement après accord explicite** au démarrage de l’implémentation Phase 2.
- **Plan de tests complet (unitaires, intégration, concurrence et passe obligatoire PostgreSQL 16 avec rôle `sikaid_test`)** :
  1. **Sessions, `_get_session_auth_hash()` & `SessionTimeoutMiddleware` (liste blanche HTTP & `skip_idle_touch`)** :
     - Validation `salted_hmac` avec `session_nonce` et rotation `SECRET_KEY` via `SECRET_KEY_FALLBACKS` ;
     - Stockage 100 % `JSONSerializer` (timestamps Unix entiers + `set_expiry(int)`) ;
     - Expiration absolue 8 h (`401 SESSION_EXPIRED` + suppression cookie `sessionid`), expiration inactivité 30 min (`401 SESSION_IDLE_TIMEOUT`), throttling 60 s de `last_activity_at` ;
     - Non-résurrection de session après `logout(request)` et idempotence de `logout` sur session expirée ;
     - **Tests explicites de la liste blanche `IDLE_TOUCH_ALLOWED_STATUS_CODES`** : actualisation vérifiée sur **`200`, `201`, `204`, `302`, `400`, `404`, `405`, `409`, `422`** ; **non-actualisation vérifiée** sur `401`, `403` (MFA manquant `RequireMFAIfMandatory`, RBAC refusé, CSRF, `Company` suspendue/fermée), `429`, `500`, `503`, codes `4xx` non documentés (`402`, `406`, `415`, `423`, `451`), vues décorées `@skip_idle_touch` / `skip_idle_touch = True` (via `process_view`), requêtes `APIKey` et pré-auth.
  2. **Login (§6), MFA, `ConsumedMFAChallenge` (`ON CONFLICT`) et politique de verrouillage** :
     - **Tests `POST /api/v1/auth/login`** : mot de passe invalide (anti-énumération `401`, throttling, et `AuditLog` ne contenant jamais l’email brut mais uniquement son hash SHA-256), mot de passe valide + MFA `enabled` (aucune session, `mfa_verify` 300 s + `sikaid_preauth`), mot de passe valide + MFA obligatoire non `enabled` (aucune session, `mfa_enrollment` 600 s + `sikaid_preauth`), mot de passe valide sans MFA actif ni obligatoire (session sans `mfa_verified_at` et vérification que `RequireMFAIfMandatory` laisse passer l’accès lorsque `user_requires_mandatory_mfa == False`), fail-closed `503` si Redis indisponible ;
     - `mfa/enroll` ne consomme pas le challenge ; `mfa/confirm` et `mfa/verify` consomment sur succès et au 5ᵉ échec (pas sur échecs 1–4) ;
     - **Double insertion concurrente** sur `consume_mfa_challenge()` sous PostgreSQL 16 (`transaction=True`) : un retour `True`, un retour `False`, transaction externe intacte ;
     - **Tests d’erreurs d’intégrité ciblés sur `consume_mfa_challenge()`** :
       - Avec un `challenge_hash` **déjà existant** : violation `CHECK` (`expires_at <= consumed_at`, `purpose="invalid"`) ou `NOT NULL` → **lève `IntegrityError`** (ne retourne jamais `False`) ;
       - Avec un `challenge_hash` **nouveau** : FK `user_id` invalide → **lève `IntegrityError`** ;
     - Double `POST /api/v1/auth/logout` pré-auth concurrent → deux `204 No Content`, une ligne `ConsumedMFAChallenge`, un seul `AuditLog` ;
     - Rejet déterministe du rejeu même si `redis.delete()` échoue (mock `RedisError`) ; purge Celery Beat respectant la marge d’1 h ;
     - **Verrouillage MFA** : 5 échecs → `locked_until = now + 15 min` + `429` + challenge brûlé (compteur PG fait foi même si Redis réinitialisé) ; tentative pendant lockout → `429` sans prolongation ; tentative après expiration de `locked_until` → `failed_attempts` remis à `0` et `locked_until = None` (1 échec post-lockout → `failed_attempts = 1` en `401`).
  3. **Onboarding & tous les parcours MFA** :
     - Cas 1 (`has_enabled_mfa=True` + `mfa_verified_at`), Cas 2 défense en profondeur (`has_enabled_mfa=True` sans `mfa_verified_at` → `mfa_verify` nominal + panne Redis post-commit + reprise `login`), Cas 3 (`has_enabled_mfa=False` → `mfa_enrollment` nominal + panne Redis post-commit + reprise `login`).
  4. **Bootstrap, Récupération *break-glass* & RBAC interne** :
     - **`bootstrap_internal_super_admin`** : mot de passe hashé Argon2id (`set_password`), login réussi, MFA obligatoire au 1er login (`mfa_enrollment`, `/api/v1/internal/...` bloqué), refus 2ᵉ exécution, refus email existant, zéro fuite du mot de passe (`stdout`, `stderr`, `caplog`, `AuditLog.metadata`) ;
     - **`recover_internal_super_admin`** : refus sans `SIKAID_BREAK_GLASS_ENABLED=true`, sans `--incident-ref`/`--reason` ou avant bootstrap initial ; mode `reset-mfa` (`UserMFA` désactivé, `RecoveryCode` invalidés, `session_nonce` tourné, `AuditLog`, `mfa_enrollment` forcé) ; mode `replace-admin` (+ `--revoke-email`, Argon2id, révocation ancien compte, `AuditLog`, login nouveau compte + MFA obligatoire, zéro fuite mot de passe, `bootstrap` toujours refusé) ;
     - Cycle de vie interne (`assign`, `change`, `suspend`, `reactivate`, `revoke`), protection dernier `internal_super_admin`, interdiction auto-attribution/auto-révocation, invariant `is_internal_staff`.
  5. **RBAC tenant, Ré-invitation `Membership` `removed`, Transfert & Fermeture** :
     - Isolation cross-tenant sur tous les endpoints, non-escalade rôles custom ;
     - **Ré-invitation après `Membership(status="removed")`** : réactivation en place sans violation `uq_membership_user_company` (`role`, `status="active"`, `removed_at=None`, `removal_reason=""`, `joined_at`, `invited_by` mis à jour), refus sur entreprise `closed` (`403 COMPANY_CLOSED`), et si nouveau rôle `Owner`/`Admin` sans MFA activé → rotation `session_nonce`, invalidation sessions existantes et parcours `mfa_enrollment` obligatoire ;
     - Transfert de propriété (refus `409 TARGET_ALREADY_OWNER`, parcours MFA destinataire, rollback intégral), `close_company` et exclusion `closed` du MFA obligatoire.
  6. **API Keys** : mapping `sandbox` → `sk_test_` / `live` → `sk_live_`, limites 90 j / 365 j, `400 CONFLICTING_EXPIRATION_PARAMETERS` si `new_ttl_days` + `new_expires_at` simultanés (et `ttl_days` + `expires_at` en création), rotation avec `grace_period_hours == 0` juste après création (`status="revoked"`, `old_key.expires_at` inchangé), grâce 1–168 h, `409 API_KEY_ALREADY_INACTIVE`, révocation d’urgence par `Owner` en `suspended`, `pepper_version`, concurrence `rotate`/`revoke`/`batch_expire`.
  7. **Passe obligatoire PostgreSQL 16 (Docker Compose, rôle `sikaid_test` + seconde connexion `psycopg` dédiée `sikaid_app`)** :
     - Toutes les `CheckConstraint`/`UniqueConstraint` et survie des données seedées (`post_migrate` + fixture `autouse`) après un test `transaction=True` ;
     - **FK composites (#1 à #5)** : `DELETE` d’une `Company` **sans `CompanyApplication`** via ORM Django **et** en SQL brut avec `Membership` et `Invitation` existants, rejet de `DELETE FROM companies_role` direct sur rôle assigné, cascade `RolePermission` lors de la suppression d’un rôle custom non assigné ;
     - `consume_mfa_challenge()` sous concurrence réelle (`transaction=True`) + tests `CHECK`/`NOT NULL` avec doublon `challenge_hash` et test FK `user_id` invalide avec nouveau `challenge_hash` ;
     - **Triggers `AuditLog` & privilèges réels `sikaid_app`** :
       - Sous `sikaid_test` : `UPDATE`/`DELETE` toujours rejetés ; test de rejet `TRUNCATE` exécutant `RESET sikaid.allow_audit_truncate` (ou `SET ... = 'off'`) avant le `TRUNCATE` puis restaurant le paramètre en `finally` ;
       - Via une **seconde connexion `psycopg` dédiée en tant que `sikaid_app`** (hors pool Django, avec identifiants de test `sikaid_app`) : `SELECT`/`INSERT` autorisés sur `audit_logs_auditlog`, `UPDATE`/`DELETE`/`TRUNCATE` rejetés (**y compris après `SET sikaid.allow_audit_truncate = 'on'`** grâce à `REVOKE TRUNCATE`), `SELECT` uniquement sur `django_migrations`, `USAGE` uniquement sur le schéma `public`, et inspection `information_schema.role_table_grants` / `pg_trigger` sur toutes les tables `audit_logs_*`.
