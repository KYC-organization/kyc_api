# Collection Postman SikaID

Ce dossier contient la collection Postman officielle de l'API SikaID (format **Postman Collection v2.1**) et son environnement local sans aucun secret ni donnée réelle.

## Fichiers

- `sikaid.postman_collection.json` : collection complète structurée dans l'ordre du parcours fonctionnel, avec scripts de test (`pm.test`), capture automatique du cookie `csrftoken`, capture automatique de `raw_key` (affichée une seule fois) et capture des identifiants (`company_id`, `application_id`, `api_key_id`, `verification_id`, etc.).
- `sikaid.local.postman_environment.json` : variables d'environnement locales (`base_url=http://127.0.0.1:8000` et variables vides ou factices). **Ne jamais commiter de mots de passe, clés API, jetons ou données personnelles réels dans ce fichier.**

---

## Prérequis locaux

1. Démarrer la stack Docker Compose (`db`, `redis`, `web`, `celery_worker`, `celery_beat`) et vérifier que les migrations sont appliquées.
2. Vérifier que `GET http://127.0.0.1:8000/api/v1/health` répond `200 OK`.
3. Préparer deux images **factices** sur votre poste pour les requêtes multipart de vérification (voir section « Images de test factices » ci-dessous).

---

## Import dans Postman

1. Ouvrir Postman puis cliquer sur **Import**.
2. Importer `docs/postman/sikaid.postman_collection.json`.
3. Importer `docs/postman/sikaid.local.postman_environment.json`.
4. Sélectionner l'environnement **SikaID - Local** en haut à droite.
5. Renseigner localement dans votre copie d'environnement (sans jamais exporter/commiter) :
   - `user_password` : mot de passe fort de test local (ex. généré localement).

---

## Contraintes respectées par la collection

- **Aucune route avec slash final** (`/api/v1/health`, `/api/v1/auth/login`, `/api/v1/verifications`, etc.).
- **Surface Dashboard & Interne** : authentification par **session Django + MFA + CSRF**. Les scripts de test lisent automatiquement le cookie `csrftoken` (ou le champ `csrfToken`) et mettent à jour la variable `{{csrf_token}}` envoyée dans l'en-tête `X-CSRFToken`.
- **Surface API B2B** (`/api/v1/api-keys/me`, `/api/v1/verifications`, `/api/v1/verifications/{{verification_id}}`, `/api/v1/webhooks`, `/api/v1/webhooks/deliveries`, `/api/v1/webhooks/deliveries/{{webhook_delivery_id}}`, `/api/v1/usage/summary`, `/api/v1/usage/records`) : authentification uniquement par en-tête `Authorization: Api-Key {{api_key}}`, **sans aucun cookie** (`disableCookies: true` configuré sur chaque requête B2B).
- **Secrets affichés une seule fois** :
  - Lors de `POST /api/v1/companies/{{company_id}}/api-keys` (et lors d'une rotation), le script de test enregistre immédiatement `raw_key` dans `{{api_key}}` et `id` dans `{{api_key_id}}`.
  - Lors de `POST /api/v1/companies/{{company_id}}/webhooks` (et `POST .../rotate-secret`), le script de test enregistre immédiatement `signing_secret` dans `{{webhook_signing_secret}}` et `id` dans `{{webhook_id}}`.

---

## Ordre d'exécution recommandé

1. **01. Santé**
   - `GET /api/v1/health` : vérifie la disponibilité de l'API et de PostgreSQL.
2. **02. Auth**
   - `GET /api/v1/auth/csrf` : initialise le cookie `csrftoken` et renseigne `{{csrf_token}}`.
   - `POST /api/v1/auth/register` : crée un compte utilisateur factice (`202 Accepted`).
   - Récupérer le jeton de vérification d'email dans les logs locaux du worker/mailhog, renseigner `{{email_verification_token}}`, puis appeler `POST /api/v1/auth/verify-email`.
   - `POST /api/v1/auth/login` : ouvre la session (ou démarre le challenge pré-auth MFA).
   - Si la MFA est demandée (`mfa_enrollment_required` ou `mfa_verification_required`) :
     - Enrôlement : `POST /api/v1/auth/mfa/enroll` (stocke `{{totp_secret}}`), générer le code TOTP à 6 chiffres dans votre application d'authentification locale, renseigner `{{totp_code}}`, puis appeler `POST /api/v1/auth/mfa/confirm` (enregistre un code de secours dans `{{recovery_code}}`).
      - Connexion ultérieure avec MFA déjà activée : `POST /api/v1/auth/mfa/verify`.
   - `GET /api/v1/auth/me` : bootstrap de session côté frontend (`user`, état MFA et appartenances entreprises actives avec permissions tenant triées, zéro donnée staff interne).
3. **03. Onboarding**
   - `POST /api/v1/onboarding/applications` : crée l'entreprise (statut `pending_validation`) et le dossier d'onboarding (`{{company_id}}` et `{{application_id}}` capturés automatiquement).
   - Si le compte Owner n'avait pas encore la MFA active, compléter l'étape MFA (dossier **02. Auth**).
4. **07. Interne (validation de l'onboarding)**
   - Se connecter avec un compte staff interne (`internal_reviewer` ou `internal_super_admin` + MFA).
   - `POST /api/v1/internal/applications/{{application_id}}/approve-onboarding` : passe l'entreprise de `pending_validation` à `sandbox`.
   - Optionnel : `POST /api/v1/internal/applications/{{application_id}}/approve-production` pour passer un dossier de production en `active`.
5. **04. Entreprise**
   - Revenir sur la session Owner/Admin de l'entreprise.
   - Consulter le profil (`GET /api/v1/companies/{{company_id}}`), les rôles (`GET .../roles` capture un `{{role_id}}`), créer/modifier/supprimer un rôle personnalisé, inviter un membre (`POST .../invitations`), lister l'équipe (`GET .../members`).
6. **05. Clés API**
   - `POST /api/v1/companies/{{company_id}}/api-keys` avec les scopes `["api_key:whoami", "verifications:create", "verifications:read", "webhooks:read", "usage:read"]` : capture `{{api_key}}` et `{{api_key_id}}`.
   - **Quota par environnement (`API_KEY_MAX_ACTIVE_PER_ENV=3`)** : maximum `3` clés actives principales en `sandbox` et `3` en `live` (indépendants, hors clés en grâce après rotation ; une révocation ou expiration libère immédiatement un emplacement). La rotation (`POST .../rotate`) reste toujours autorisée à `3/3`, y compris avec période de grâce.
   - `GET /api/v1/api-keys/me` : valide la clé B2B sans cookie.
   - Tester éventuellement `POST .../rotate` (met à jour `{{api_key}}` et `{{api_key_id}}`) puis `POST .../revoke` sur l'ancienne clé.
   - **Cas d'erreur** : `409 API_KEY_LIMIT_EXCEEDED` lors d'une 4e création dans le même environnement au plafond `3/3`.
7. **06. Vérifications B2B**
   - Sélectionner deux images factices locales dans les champs `front` et `back` (onglet **Body > form-data**).
   - `POST /api/v1/verifications` (`mode=extraction`) puis `POST /api/v1/verifications` (`mode=verification` avec `declared_data` fictif) : vérifie `201 Created`, `status="pending"` et capture `{{verification_id}}`.
   - Attendre **2 à 3 secondes** que `celery_worker` traite la tâche (moteur simulé par défaut en dev), puis exécuter `GET /api/v1/verifications/{{verification_id}}` : vérifie `status="completed"`, `comparison_result` (`match` avec le scénario `perfect`), `field_verdicts` et l'absence totale de valeur extraite ou déclarée.
   - Exécuter `GET /api/v1/verifications` (liste paginée) et les requêtes du sous-dossier **Cas d'erreur** (un seul fichier, champ `selfie`, mode inconnu, `declared_data` incomplet, `declared_data` en `mode=extraction`).
8. **08. Webhooks (Dashboard & API B2B)**
   - Renseigner `{{webhook_url}}` avec une URL cible HTTPS publique (port `443`), ou une URL locale de récepteur de test uniquement si `WEBHOOK_ALLOW_INSECURE_URLS=true` est activé en environnement de développement.
   - **Dashboard (session + MFA + CSRF)** : `POST /api/v1/companies/{{company_id}}/webhooks` (capture `{{webhook_id}}` et `{{webhook_signing_secret}}` affiché une seule fois), `GET .../webhooks`, `GET .../webhooks/{{webhook_id}}`, `PATCH .../webhooks/{{webhook_id}}`, `POST .../rotate-secret` (rotation immédiate), `GET .../webhooks/deliveries` (capture `{{webhook_delivery_id}}`), `GET .../webhooks/deliveries/{{webhook_delivery_id}}`, puis `DELETE .../webhooks/{{webhook_id}}` (*soft-delete* conservant l'historique).
   - **API B2B (sans cookie, scope `webhooks:read`, lecture seule)** : `GET /api/v1/webhooks`, `GET /api/v1/webhooks/deliveries` et `GET /api/v1/webhooks/deliveries/{{webhook_delivery_id}}`.
   - **Cas d'erreur** : URL HTTP/locale rejetée par anti-SSRF (`400`), filtre de livraison invalide (`400 INVALID_FILTER_PARAMETER`), mutation sur `/api/v1/webhooks` refusée (`405`).
9. **09. Consommation (Dashboard & API B2B)**
   - **Dashboard (session + MFA + RBAC `usage.read`, Owner/Admin/Analyst uniquement ; Viewer refusé en `403`)** : `GET /api/v1/companies/{{company_id}}/usage/summary` (agrégats UTC, ventilations et série `day`/`month` sans PII ni prix) et `GET /api/v1/companies/{{company_id}}/usage/records` (liste paginée des `UsageRecord` immuables).
   - **API B2B (sans cookie, scope `usage:read`, lecture seule)** : `GET /api/v1/usage/summary` et `GET /api/v1/usage/records`, strictement cloisonnés sur le couple `(company_id, environment)` de la clé API.
   - **Cas d'erreur** : filtre invalide (`400 INVALID_USAGE_FILTER`), plage supérieure à `366` jours en `granularity=day` (`400 USAGE_RANGE_TOO_LARGE`), filtre `environment` divergent sur surface B2B (`400`), mutation sur `/api/v1/usage/records` refusée (`405`).
10. **10. Dashboard client**
    - **Session + MFA + RBAC strict (Viewer refusé en 403 sur les 6 routes ; Analyst refusé en 403 sur les 2 exports)** :
      - GET /api/v1/companies/{{company_id}}/dashboard/summary (dashboard.read) : vue d'ensemble UTC (vérifications, consommation UsageRecord, compteurs de ressources actives).
      - GET /api/v1/companies/{{company_id}}/dashboard/verifications ( erifications.read) : historique paginé et filtrable sans PII ni image.
      - GET /api/v1/companies/{{company_id}}/dashboard/verifications/{{verification_id}} ( erifications.read) : détail non sensible (404 hors tenant).
      - GET /api/v1/companies/{{company_id}}/dashboard/activity ( udit_logs.read) : journal AuditLog tenant filtré (liste blanche stricte, sans staff interne ni IP/user_agent).
      - GET /api/v1/companies/{{company_id}}/dashboard/exports/verifications?export_format=csv|json et GET /api/v1/companies/{{company_id}}/dashboard/exports/usage?export_format=csv|json (
eports.export, Owner/Admin uniquement, max 5 000 lignes, plafond 366 j UTC, protection anti-CSV-injection, AuditLog systématique).
    - **En-têtes vérifiés** : Cache-Control: no-store, Pragma: no-cache, X-Content-Type-Options: nosniff (+ Content-Disposition: attachment sur les exports).
    - **Cas d'erreur** : ?export_format=xml (400 INVALID_EXPORT_FORMAT),  ction=internal.role_assigned (400 INVALID_ACTIVITY_ACTION), plage > 366 jours (400 DASHBOARD_RANGE_TOO_LARGE), mutation POST sur /summary (405).
    - **Piège DRF évité** : toujours utiliser ?export_format=csv|json (jamais ?format=).
11. **11. Facturation (Interne & Client)**
    - **Variables d'environnement** : `billing_plan_id`, `billing_invoice_id`, `billing_from`, `billing_to` (vides par défaut, renseignées localement ou capturées automatiquement ; aucun secret ni donnée réelle).
    - **Interne (`internal_super_admin` + MFA + `X-CSRFToken`)** : création et liste des plans (`POST/GET /api/v1/internal/billing/plans`), tarifs historisés (`POST/GET .../rates`), assignations entreprise (`POST/GET .../assignments`), factures brouillons inclus (`GET .../invoices`, `POST .../invoices/draft`, `GET .../invoices/{{billing_invoice_id}}`), émission séquentielle `SIK-YYYY-NNNNNN` (`POST .../issue`), règlement manuel append-only (`POST .../payments`), annulation sans suppression (`POST .../void`).
    - **Client (lecture seule, Owner/Admin + MFA uniquement ; Analyst et Viewer refusés en `403`, brouillons strictement masqués)** : `GET /api/v1/companies/{{company_id}}/billing/plan`, `GET .../billing/statement?from=&to=`, `GET .../billing/invoices`, `GET .../billing/invoices/{{billing_invoice_id}}`.
    - **Cas d'erreur** : trop-perçu (`400 INVOICE_OVERPAYMENT`), mutation interne sans `X-CSRFToken` (`403`), mutations client (`405`).
    - **En-têtes vérifiés** : `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`.
12. **12. Administration interne & Support**
    - **Variables d'environnement** : `internal_application_id`, `internal_note_id`, `support_verification_id`, `support_delivery_id`, `internal_from`, `internal_to` (vides par défaut ; aucun secret ni donnée réelle).
    - **Session staff & Vue d'ensemble (`internal_super_admin`, `internal_compliance_reviewer` ou `internal_support` + MFA)** : `GET /api/v1/internal/me` (identité, rôle actif et permissions `internal.*`), `GET /api/v1/internal/overview`, `GET /api/v1/internal/applications` (capture `{{internal_application_id}}`), `GET /api/v1/internal/applications/{{internal_application_id}}`, `GET /api/v1/internal/audit-logs` (sans `ip_address` ni `user_agent`).
    - **Support multi-tenant (`internal_super_admin` ou `internal_support` + MFA ; `internal_compliance_reviewer` refusé en `403`)** :
      - `GET /api/v1/internal/support/companies/{{company_id}}/overview` (plan actif et compteurs factures sans montants) ;
      - `GET /api/v1/internal/support/companies/{{company_id}}/notes` et `POST .../notes` (`X-CSRFToken`, capture `{{internal_note_id}}`) ;
      - `GET /api/v1/internal/support/verifications` (capture `{{support_verification_id}}`) et `GET .../verifications/{{support_verification_id}}` (zéro PII ni image) ;
      - `GET /api/v1/internal/support/webhook-deliveries` (capture `{{support_delivery_id}}`), `GET .../webhook-deliveries/{{support_delivery_id}}` et `POST .../replay` (`X-CSRFToken`) ;
      - `GET /api/v1/internal/support/usage`.
    - **Cas d'erreur** : plage > 366 jours (`400`), mutation sans `X-CSRFToken` (`403`), route en lecture seule en `POST`/`DELETE` (`405`), rejeu d'une livraison non `failed` (`409`).
    - **En-têtes vérifiés** : `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`.
13. **02. Auth — Déconnexion**
    - `POST /api/v1/auth/logout` (`204 No Content`).

---

## Images de test factices (ne jamais commiter de pièce d'identité)

Aucune image d'identité réelle ni aucun fichier binaire d'image n'est versionné dans Git. Pour tester les endpoints `POST /api/v1/verifications`, générez localement deux petits JPEG synthétiques hors dépôt (par exemple dans votre dossier temporaire) :

### Avec Python + Pillow (ou via le conteneur `web`)

```powershell
# PowerShell (en local si Pillow est installé, ou dans un dossier temporaire)
python -c "from PIL import Image; Image.new('RGB', (640, 400), (40, 80, 140)).save('demo_front.jpg', 'JPEG'); Image.new('RGB', (640, 400), (140, 80, 40)).save('demo_back.jpg', 'JPEG')"
```

Ou via le conteneur Docker déjà installé :

```powershell
docker compose exec -T web python -c "from PIL import Image; Image.new('RGB', (640, 400), (40, 80, 140)).save('/tmp/demo_front.jpg', 'JPEG'); Image.new('RGB', (640, 400), (140, 80, 40)).save('/tmp/demo_back.jpg', 'JPEG')"
docker compose cp web:/tmp/demo_front.jpg "$env:TEMP\sikaid_demo_front.jpg"
docker compose cp web:/tmp/demo_back.jpg "$env:TEMP\sikaid_demo_back.jpg"
```

Dans Postman, pour chaque requête `POST /api/v1/verifications` (onglet **Body > form-data**), attachez `sikaid_demo_front.jpg` au champ fichier `front` et `sikaid_demo_back.jpg` au champ fichier `back`. L'API accepte les formats `image/jpeg`, `image/png`, `image/webp`, `image/heic` et `image/heif` (validés par *magic bytes*, stockés intacts sans ré-encodage).

> **Rappel sécurité** : ne placez jamais de vraie CNI, photo d'identité ou donnée personnelle réelle dans Postman ni dans le dépôt Git. Les valeurs de `declared_data` présentes dans la collection (`EXÉMPLETEST`, `Prénom Démo-Un`, `1990-01-01`, `0000-111-2222`, `Ville-Démo`) sont 100 % fictives et alignées sur le scénario simulé `perfect`.

---

## Procédure de mise à jour de la collection

À chaque nouvelle phase qui ajoute ou modifie des endpoints :

1. Démarrer l'API locale afin que le schéma OpenAPI soit accessible sur `http://127.0.0.1:8000/api/schema/`.
2. Dans Postman : **Import > Link** → saisir `http://127.0.0.1:8000/api/schema/` pour générer une collection temporaire contenant toutes les nouvelles routes et leurs schémas à jour.
3. Comparer les nouvelles routes/modifications avec `docs/postman/sikaid.postman_collection.json`, reporter les requêtes ajoutées ou modifiées dans le bon dossier du parcours et ajouter les scénarios manquants (cas nominaux, cas d'erreur, scripts `pm.test`, en-têtes `X-CSRFToken` ou `Authorization: Api-Key` avec `disableCookies: true`).
4. Vérifier que :
   - toutes les routes sont **sans slash final** ;
   - aucune donnée réelle, clé API, cookie ou mot de passe n'a été exporté dans `sikaid.postman_collection.json` ou `sikaid.local.postman_environment.json` ;
   - les deux fichiers JSON sont valides (`python -m json.tool`).
5. Mettre à jour ce `README.md` si l'ordre d'exécution ou les variables d'environnement changent.
