# 01 — Authentification, Sessions, CSRF et MFA TOTP

Ce guide couvre la gestion de l'identité utilisateur, des cookies de sécurité, de la protection CSRF, des timeouts de session et de la machine à états **Auth + MFA TOTP**, partagée entre le **Portail Client (`app.sikaid.com`)** et le **Back-Office Interne (`admin.sikaid.com`)**.

---

## 1. Cookies exacts émis par le backend

| Nom exact | Rôle | `HttpOnly` | `SameSite` | `Path` | `Secure` (dev / prod) | Durée de vie |
|---|---|---|---|---|---|---|
| `csrftoken` | Jeton anti-CSRF | `False` | `Lax` | `/` | `False` / `True` | Cookie Django CSRF standard |
| `sessionid` | Session Django authentifiée | `True` | `Lax` | `/` | `False` / `True` | Max `28 800 s` (8 h) / idle `1 800 s` (30 min) |
| `sikaid_preauth` | Challenge pré-authentification MFA stocké dans Redis `/2` | `True` | `Lax` | `/api/v1/auth/` | `False` / `True` | `300 s` (`mfa_verify`) ou `600 s` (`mfa_enrollment`) |

> **Notes importantes** :
> - Le cookie `sikaid_preauth` a pour chemin strict `/api/v1/auth/` : le navigateur ne l'envoie qu'aux endpoints d'authentification (`mfa/enroll`, `mfa/confirm`, `mfa/verify`, `logout`).
> - Toutes les réponses d'authentification incluent `Cache-Control: no-store` et `Pragma: no-cache` : ne jamais mettre ces réponses en cache côté client.

---

## 2. Flux CSRF (`GET /api/v1/auth/csrf` -> `X-CSRFToken`)

Les requêtes mutantes (`POST`, `PATCH`, `DELETE`) sous session ou protégées par `@csrf_protect` (notamment `POST /api/v1/auth/login` et `POST /api/v1/auth/logout`, ainsi que toutes les routes authentifiées via `SessionAuthentication`) exigent un jeton CSRF valide.

### Séquence recommandée au démarrage de l'application
1. Appeler **`GET /api/v1/auth/csrf`** (avec `credentials: "include"` / `withCredentials: true`).
   - Réponse `200 OK` :
     ```json
     {
       "csrfToken": "<jeton_csrf>"
     }
     ```
   - Pose simultanément le cookie `csrftoken` en host-only et retourne sa valeur dans le JSON (pratique si le frontend est sur un autre port/sous-domaine et ne lit pas `document.cookie` directement).
2. Mémoriser `csrfToken` en mémoire (ou relire `GET /api/v1/auth/csrf` après une connexion/déconnexion ou une `403` CSRF) et l'envoyer dans l'en-tête HTTP :
   ```text
   X-CSRFToken: <jeton_csrf>
   ```
   sur **toutes les requêtes `POST`, `PATCH` et `DELETE`**.
3. **À faire après `login`, `mfa/confirm`, `mfa/verify` et `logout`** : rafraîchir le jeton via `GET /api/v1/auth/csrf`, car Django fait tourner la clé de session à l'authentification/déconnexion.

---

## 3. Timeouts de session et rafraîchissement d'inactivité

Le middleware `SessionTimeoutMiddleware` (`apps/users/middleware.py`) applique des règles strictes côté serveur :

| Règle | Valeur exacte | Code d'erreur HTTP en cas d'expiration | Action UI attendue |
|---|---|---|---|
| **Durée absolue maximale** | **`28 800 s` (8 heures)** depuis `login` / `mfa/*` | `401` `{ "code": "SESSION_EXPIRED", "detail": "..." }` | Vider l'état local, rediriger vers `/login` avec message explicite |
| **Durée d'inactivité** | **`1 800 s` (30 minutes)** sans activité éligible | `401` `{ "code": "SESSION_IDLE_TIMEOUT", "detail": "..." }` | Vider l'état local, rediriger vers `/login` (« session expirée pour inactivité ») |
| **Throttling du rafraîchissement** | **`60 s`** (`SESSION_IDLE_TOUCH_INTERVAL_SECONDS`) | — | Évite une écriture session à chaque requête |

### Liste blanche stricte de rafraîchissement (`IDLE_TOUCH_ALLOWED_STATUS_CODES`)
`last_activity_at` n'est prolongé (au plus 1 fois toutes les 60 s) **que** si la réponse HTTP fait partie des codes autorisés :
- **Succès** : `200`, `201`, `202`, `204`
- **Redirections** : `301`, `302`, `303`, `304`, `307`, `308`
- **Erreurs fonctionnelles bénignes** : `400`, `404`, `405`, `409`, `422`

> **Conséquence UI importante** : les réponses **`401`**, **`403`**, **`429`** et **`5xx`** ne rafraîchissent **jamais** le compteur d'inactivité. Évitez également de mettre en place un polling agressif inutile qui maintiendrait artificiellement la session ouverte si l'utilisateur est absent.

Routes publiques exemptées du contrôle de timeout : `/api/v1/health`, `/api/v1/auth/csrf`, `/api/v1/auth/login`, `/api/v1/auth/register`, `/api/v1/auth/verify-email`, `/api/v1/auth/password-reset/request`, `/api/v1/auth/password-reset/confirm`, ainsi que `POST /api/v1/auth/logout`.

---

## 4. Diagramme d'états — Authentification & MFA TOTP

```mermaid
flowchart TD
    Start(["Visiteur non connecté"]) --> Csrf["GET /api/v1/auth/csrf"]
    Csrf --> Register["POST /api/v1/auth/register (202)"]
    Register --> VerifyEmail["POST /api/v1/auth/verify-email (200)"]
    Csrf --> Login["POST /api/v1/auth/login"]

    Login -->|"401 INVALID_CREDENTIALS"| Login
    Login -->|"next_step = authenticated (sessionid)"| AppReady(["Session active sans MFA"])
    Login -->|"next_step = mfa_verification_required (cookie sikaid_preauth, 300s)"| MfaVerify["POST /api/v1/auth/mfa/verify"]
    Login -->|"next_step = mfa_enrollment_required (cookie sikaid_preauth, 600s)"| MfaEnroll["POST /api/v1/auth/mfa/enroll"]

    MfaEnroll -->|"secret + provisioning_uri"| MfaConfirm["POST /api/v1/auth/mfa/confirm (code TOTP)"]
    MfaConfirm -->|"next_step = authenticated + 10 recovery_codes UNE FOIS (sessionid)"| ShowRecovery["Afficher / sauvegarder les 10 codes de secours"]
    ShowRecovery --> MfaReady(["Session active avec MFA vérifiée"])

    MfaVerify -->|"200 next_step = authenticated (sessionid)"| MfaReady
    MfaVerify -->|"401 INVALID_MFA_CODE"| MfaVerify
    MfaVerify -->|"429 MFA_LOCKED (retry_after)"| Locked["Verrouillé 15 min"]
    MfaVerify -->|"401 PREAUTH_EXPIRED / PREAUTH_INVALID"| Login

    AppReady -->|"POST /api/v1/auth/mfa/enroll (volontaire)"| MfaEnroll
    AppReady -->|"Onboarding ou acceptation invitation Owner/Admin"| MfaEnroll
    AppReady -->|"POST /api/v1/auth/logout (204)"| Start
    MfaReady -->|"POST /api/v1/auth/logout (204)"| Start
```

---

## 5. Spécification complète des endpoints `/api/v1/auth/...`

Tous les chemins sont **sans slash final** et retournent `Cache-Control: no-store`.

### 5.1 Inscription, vérification email et mot de passe oublié

| Méthode & Route | Corps JSON | Réponse nominale | Règles UX & erreurs |
|---|---|---|---|
| `POST /api/v1/auth/register` | `{ "email", "password", "first_name"?, "last_name"? }` | `202 Accepted` `{ "detail": "Si cette adresse est éligible, un email de vérification a été envoyé." }` | **Anti-énumération** : même réponse `202` si l'email existe déjà. Rate limit : `20/min` (IP), `10/min` (email). Si mot de passe trop faible : `400 INVALID_PASSWORD` avec `{ "code", "detail", "errors": [...] }`. |
| `POST /api/v1/auth/verify-email` | `{ "token" }` | `200 OK` `{ "detail": "Votre adresse email a été vérifiée." }` | Jeton valable `24 h`, usage unique. Si invalide/expiré : `400 INVALID_OR_EXPIRED_TOKEN`. |
| `POST /api/v1/auth/password-reset/request` | `{ "email" }` | `202 Accepted` `{ "detail": "Si un compte correspond à cette adresse, un email de réinitialisation a été envoyé." }` | **Anti-énumération**. Rate limit : `20/min` (IP), `10/min` (email). |
| `POST /api/v1/auth/password-reset/confirm` | `{ "token", "new_password" }` | `200 OK` `{ "detail": "Votre mot de passe a été réinitialisé." }` | Jeton valable `30 min`. Tourne `session_nonce` (invalide immédiatement toutes les sessions et challenges pré-auth existants). Erreurs : `400 INVALID_OR_EXPIRED_TOKEN`, `400 INVALID_PASSWORD`. |

### 5.2 Connexion & Déconnexion

| Méthode & Route | Protections | Corps JSON | Réponse nominale | Détails |
|---|---|---|---|---|
| `POST /api/v1/auth/login` | CSRF + Rate limit (`20/min` IP, `10/min` email) | `{ "email", "password" }` | `200 OK` `{ "next_step": "..." }` | 3 valeurs possibles de `next_step` : `"authenticated"` (pose `sessionid`), `"mfa_verification_required"` (pose `sikaid_preauth` 300 s), `"mfa_enrollment_required"` (pose `sikaid_preauth` 600 s). Échec : `401 INVALID_CREDENTIALS`. |
| `GET /api/v1/auth/me` | `sessionid` active (`SessionAuthentication` + `IsAuthenticated`) | *(aucun)* | `200 OK` `{ "user": {...}, "memberships": [...] }` | Bootstrap SPA au rechargement (`F5`). Retourne `user` (`id`, `email`, `is_email_verified`, `mfa_enabled`, `mfa_mandatory`, `mfa_verified`) et `memberships[]` actives (hors adhésions retirées/suspendues et entreprises `closed`) avec `permissions[]` tenant triées. **Aucune information staff interne exposée.** En-têtes : `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`. |
| `POST /api/v1/auth/logout` | CSRF (idempotent) | *(aucun corps)* | `204 No Content` | Consomme tout challenge `sikaid_preauth` actif, vide la session Django, supprime `sessionid` et `sikaid_preauth`. Retourne toujours `204` même si la session ou le cookie pré-auth a déjà expiré. |

### 5.3 Cycle de vie MFA TOTP

| Méthode & Route | Auth requise | Corps JSON | Réponse nominale | Règles UX & erreurs |
|---|---|---|---|---|
| `POST /api/v1/auth/mfa/enroll` | Cookie `sikaid_preauth` (`mfa_enrollment`) OU `sessionid` active | *(aucun corps, `request=None`)* | `200 OK` `{ "secret", "provisioning_uri", "issuer" }` | Génère un secret TOTP chiffré en attente (`issuer`: `"SikaID"`). L'UI doit afficher un QR code depuis `provisioning_uri` **et** permettre la copie manuelle de `secret`. Ne consomme pas `sikaid_preauth`. `409 MFA_ALREADY_ENABLED` si déjà actif. |
| `POST /api/v1/auth/mfa/confirm` | Cookie `sikaid_preauth` (`mfa_enrollment`) OU `sessionid` active | `{ "code": "123456" }` | `200 OK` `{ "next_step": "authenticated", "recovery_codes": ["..."] }` | Valide le 1er code TOTP, active la MFA, émet **10 codes de récupération affichés UNE SEULE FOIS**. L'UI doit imposer à l'utilisateur de copier/télécharger ces 10 codes avant de continuer. Ouvre la session `sessionid` (si pré-auth) ou met à jour `mfa_verified_at` (si déjà connecté). Erreurs : `401 INVALID_MFA_CODE`, `409 MFA_NOT_PENDING`, `429 MFA_LOCKED`. |
| `POST /api/v1/auth/mfa/verify` | Cookie `sikaid_preauth` (`mfa_verify`) uniquement | `{ "code": "123456" }` **OU** `{ "recovery_code": "..." }` *(exactement un des deux)* | `200 OK` `{ "next_step": "authenticated" }` | Consomme définitivement le challenge pré-auth (anti-rejeu Redis + PostgreSQL `ConsumedMFAChallenge`), supprime `sikaid_preauth` et pose `sessionid`. Erreurs : `401 INVALID_MFA_CODE`, `401 PREAUTH_EXPIRED`, `401 PREAUTH_ALREADY_USED`, `429 MFA_LOCKED`. |
| `POST /api/v1/auth/mfa/disable` | `sessionid` uniquement (et CSRF) | `{ "current_password", "code" \| "recovery_code" }` | `204 No Content` | Désactive la MFA volontaire, tourne `session_nonce` et déconnecte l'utilisateur (`sessionid` supprimé). **Refusé (`403 MFA_MANDATORY_CANNOT_DISABLE`)** dès que l'utilisateur est `Owner`/`Admin` d'une entreprise (active ou invitée) ou staff interne actif : masquer/désactiver le bouton dans l'UI si MFA obligatoire. |

### 5.4 Verrouillage anti brute-force MFA
- Seuil exact (`apps/users/services/mfa.py`) : **`5` tentatives MFA échouées** déclenchent un verrouillage de **`15 minutes`** en base PostgreSQL.
- Code retourné : **`429 Too Many Requests`** avec payload :
  ```json
  {
    "code": "MFA_LOCKED",
    "detail": "Trop de tentatives MFA échouées. Réessayez plus tard.",
    "retry_after": 899
  }
  ```
- L'UI doit afficher un compte à rebours basé sur `retry_after` (secondes) et désactiver la soumission du code pendant le délai.

### 5.5 Qui doit obligatoirement activer la MFA ? (`is_mfa_mandatory_for_user`)
- Tout membre **`Owner`** ou **`Admin`** (adhésion active ou invitation en attente) dans n'importe quelle entreprise.
- Tout membre du **personnel interne SikaID** (`is_internal_staff=True` avec `InternalRoleAssignment` actif).
- À la soumission d'onboarding (`POST /api/v1/onboarding/applications`) ou à l'acceptation d'une invitation `Owner`/`Admin` (`POST /api/v1/invitations/accept`), si la session courante n'a pas encore de MFA vérifiée, le backend **invalide/ferme la session courante** et enchaîne sur l'enrôlement ou la vérification MFA.
