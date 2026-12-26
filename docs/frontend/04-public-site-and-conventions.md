# 04 — Site 3 : Vitrine & Documentation publique B2B (`sikaid.com`) + Conventions transverses

Ce document définit :
1. le périmètre exact de la **documentation développeurs publique** exposée sur le **Site 3 (`sikaid.com` / `docs.sikaid.com`)** ;
2. les **conventions transverses HTTP, erreurs, pagination et dates UTC** communes à tous les frontends SikaID.

---

## 1. Site 3 (`sikaid.com`) — Périmètre strict de la documentation développeurs B2B

### 1.1 Cloisonnement absolu du contenu public
La documentation publique s'adresse **exclusivement** aux intégrateurs backend B2B utilisant une clé API d'entreprise.

> **Interdiction stricte (sécurité par cloisonnement)** :
> Le site public `sikaid.com` / `docs.sikaid.com` ne doit **jamais** documenter ni mentionner les routes `/api/v1/internal/...`, l'architecture du Back-Office interne (`admin.sikaid.com`), les notes support ou les endpoints internes de facturation/gouvernance.

### 1.2 Authentification B2B documentée publiquement
- En-tête HTTP unique sur chaque appel :
  ```text
  Authorization: Api-Key <secret>
  ```
- Préfixes des clés : `sk_test_...` (`sandbox`) et `sk_live_...` (`live`).
- Aucun cookie (`sessionid`, `csrftoken`) ni jeton `X-CSRFToken` n'est utilisé sur les routes B2B machine-à-machine.
- L'environnement (`sandbox` vs `live`) et l'entreprise (`company_id`) sont déduits **exclusivement** de la clé API côté serveur.

### 1.3 Catalogue exact des routes B2B publiques (sans slash final)

| Méthode & Route | Scope requis | Description |
|---|---|---|
| `GET /api/v1/health` | *(public)* | Santé de l'API (`status`, `version`, `checks`). |
| `GET /api/v1/api-keys/me` | `api_key:whoami` | Métadonnées de la clé courante (`id`, `prefix`, `environment`, `company_id`, `scopes`, `expires_at`). |
| `POST /api/v1/verifications` | `verifications:create` | Soumission `multipart/form-data` (recto + verso obligatoires). Limite par clé API : `30/min` (défaut). |
| `GET /api/v1/verifications` | `verifications:read` | Liste paginée (`20` / max `100`, `?status=`, `?external_reference=`). Limite : `120/min` (défaut). |
| `GET /api/v1/verifications/{verification_id}` | `verifications:read` | Détail sans valeur extraite (`comparison_result`, `field_verdicts`, `is_simulated`). |
| `GET /api/v1/webhooks` | `webhooks:read` | Endpoints configurés de `(company, environment)` (paginé `20` / max `100`). |
| `GET /api/v1/webhooks/deliveries` | `webhooks:read` | Historique des livraisons (`?endpoint_id=`, `?status=`, `?event_type=`, `?verification_id=`). |
| `GET /api/v1/webhooks/deliveries/{delivery_id}` | `webhooks:read` | Détail d'une livraison incluant `payload` non-PII. |
| `GET /api/v1/usage/summary` | `usage:read` | Synthèse agrégée UTC `[from, to)` de l'environnement de la clé (`granularity=day|month`). |
| `GET /api/v1/usage/records` | `usage:read` | Liste paginée (`20` / max `100`) des `UsageRecord` de l'environnement de la clé. |

### 1.4 Contrat d'upload et de formats d'images (`POST /api/v1/verifications`)
- **Content-Type** : `multipart/form-data` uniquement (`415 UNSUPPORTED_MEDIA_TYPE` sinon).
- **Champs autorisés** :
  - `mode` *(obligatoire)* : `"extraction"` ou `"verification"`.
  - `document_type` *(optionnel, défaut `"national_id"`)* : `"national_id"`.
  - `country` *(optionnel, défaut `"TG"`)* : code ISO à 2 lettres.
  - `external_reference` *(optionnel, max 128 car.)* : identifiant technique corrélé côté client (**ne jamais y placer de PII**).
  - `declared_data` *(chaîne JSON)* : **refusé** en `mode=extraction` (`400 DECLARED_DATA_NOT_ALLOWED`), **obligatoire** en `mode=verification` avec les 4 champs requis (`last_name`, `first_names`, `date_of_birth` au format `YYYY-MM-DD` ou `JJ-MM-AAAA`, `document_number` comparé au recto `front_document_number`) et 3 champs optionnels (`expiry_date`, `sex` `M`/`F`, `place_of_birth`).
  - `front` et `back` *(obligatoires)* : exactement 1 fichier image pour le recto et 1 fichier image pour le verso.
  - **Aucune biométrie acceptée** : les champs inconnus (`selfie`, `face`, `photo`, etc.) sont rejetés (`400 UNKNOWN_FIELDS`).
- **Formats & limites techniques vérifiés côté serveur** (`apps/verifications/services/validation.py`) :
  - Formats autorisés (détection par **octets magiques**, contrôle anti-polyglotte et décodage Pillow — jamais par l'extension du fichier) : **`image/jpeg`**, **`image/png`**, **`image/webp`**, **`image/heic`**, **`image/heif`** (AVIF explicitement exclu).
  - Taille max par fichier : **5 Mio** (`5 242 880` octets → `400 DOCUMENT_TOO_LARGE`).
  - Taille max totale de la requête multipart : **11 Mio** (`11 534 336` octets → `413 PAYLOAD_TOO_LARGE`).
  - Dimensions : entre **`100 px`** et **`8 000 px`** par côté (`400 IMAGE_DIMENSIONS_INVALID`), maximum **`25 000 000` pixels** au total (`400 IMAGE_PIXEL_LIMIT_EXCEEDED`).
- **Précision métier obligatoire dans la doc publique** : un verdict `comparison_result = "match"` (et les `field_verdicts`) indique uniquement une **concordance textuelle** entre données extraites et données déclarées ; il ne garantit ni l'authenticité du document officiel ni l'identité physique du porteur.

### 1.5 Vérification de signature Webhook (HMAC-SHA256 & anti-rejeu 300 s)
À documenter dans la section Webhooks de `sikaid.com` :
- **En-têtes reçus** :
  - `X-SikaID-Event` (`verification.completed` | `verification.failed`)
  - `X-SikaID-Delivery-Id` (UUID unique)
  - `X-SikaID-Timestamp` (entier Unix UTC en secondes)
  - `X-SikaID-Signature` au format `t=<timestamp>,v1=<hex_hmac_sha256>`
- **Règles de vérification côté récepteur** :
  1. Vérifier que `abs(now_utc - timestamp) <= 300` secondes (**fenêtre anti-rejeu de 5 minutes**).
  2. Construire la chaîne signée en octets à partir du **corps brut exact** reçu (ne jamais parser puis re-sérialiser en JSON) :
     ```text
     <timestamp>.<raw_body>
     ```
  3. Calculer `HMAC-SHA256(signing_secret, signed_bytes)` en hexadécimal minuscule et comparer à `v1` en **temps constant** (`hmac.compare_digest` en Python, `crypto.timingSafeEqual` en Node.js).
  4. Dédupliquer idéalement sur `event_id` ou `X-SikaID-Delivery-Id` et répondre `2xx` rapidement (timeout SikaID `10 s`, jusqu'à `5` tentatives avec backoff).

---

## 2. Conventions transverses pour tous les Frontends (Sites 1, 2 et 3)

### 2.1 Format d'erreur uniforme et comportement UI par code HTTP

Toutes les exceptions métier SikaID retournent le format JSON uniforme :
```json
{
  "code": "STRING_ERROR_CODE",
  "detail": "Message lisible en français."
}
```
*(Cas particuliers possibles : `retry_after` en secondes sur `429 MFA_LOCKED`, `errors` liste sur `400 INVALID_PASSWORD`, ou erreurs DRF champ-par-champ `{ "<field>": ["..."] }` sur certains validateurs de sérialiseurs — prévoir un parseur d'erreur qui gère les deux formats.)*

| Code HTTP | Signification SikaID | Comportement UI recommandé |
|---|---|---|
| **`400`** | Paramètre, période `[from, to)`, granularité, filtre, mot de passe ou payload invalide (ex. `EXPORT_LIMIT_EXCEEDED`, `INVALID_PERIOD`, `INVALID_FILTER_PARAMETER`) | Afficher le `detail` sous le formulaire ou dans un bandeau inline sans déconnecter l'utilisateur. |
| **`401`** | Non authentifié, session expirée (`SESSION_EXPIRED`, `SESSION_IDLE_TIMEOUT`), challenge pré-auth expiré/déjà utilisé (`PREAUTH_EXPIRED`, `PREAUTH_ALREADY_USED`), ou identifiants/code MFA invalides (`INVALID_CREDENTIALS`, `INVALID_MFA_CODE`) | Sur `SESSION_EXPIRED` / `SESSION_IDLE_TIMEOUT` / `PREAUTH_*` : purger l'état local et rediriger vers `/login`. Sur `INVALID_CREDENTIALS` / `INVALID_MFA_CODE` : afficher l'erreur dans le formulaire. |
| **`403`** | Permission RBAC manquante (`TENANT_ACCESS_DENIED`, `INTERNAL_ACCESS_DENIED`), MFA requise (`MFA_REQUIRED`), email non vérifié (`EMAIL_NOT_VERIFIED`), ou statut d'entreprise bloquant (`COMPANY_PENDING_VALIDATION`, `COMPANY_SUSPENDED`, `COMPANY_CLOSED`) | Ne jamais déconnecter. Afficher un écran/bandeau adapté au `code` (écran d'attente, bandeau suspendu, accès refusé rôle). |
| **`404`** | Ressource inexistante ou hors périmètre tenant (anti-fuite d'UUID entre entreprises, facture `draft` masquée côté client) | Afficher une vue « Ressource introuvable » et proposer le retour à la liste parente. |
| **`405`** | Méthode HTTP non supportée sur l'endpoint | Erreur d'intégration client : vérifier la méthode HTTP et l'absence de slash final. |
| **`409`** | Conflit métier : quota clés API (`API_KEY_LIMIT_EXCEEDED` `3/3`, `API_KEY_GRACE_LIMIT_EXCEEDED`), quota webhooks (`WEBHOOK_LIMIT_EXCEEDED`), rôle utilisé (`ROLE_IN_USE`), dernier Owner / Super Admin (`LAST_OWNER_PROTECTED`, `LAST_INTERNAL_SUPER_ADMIN`), état incompatible (`WEBHOOK_DELIVERY_NOT_FAILED`, `INVALID_APPLICATION_STATE`) | Afficher le `detail` explicatif dans une notification d'alerte et rafraîchir les données affichées. |
| **`413` / `415`** | Requête trop volumineuse (`PAYLOAD_TOO_LARGE` > 11 Mio) ou mauvais `Content-Type` | Contrôler la taille des fichiers avant envoi et afficher un message clair à l'utilisateur. |
| **`429`** | Rate limit atteint (`register`, `login`, `password-reset`, B2B `verifications`) ou verrouillage MFA (`MFA_LOCKED` 15 min avec `retry_after`) | Lire `retry_after` (JSON) ou `Retry-After` (en-tête HTTP), bloquer le bouton pendant le délai et afficher le temps d'attente. |
| **`503`** | Stockage Redis pré-auth temporairement indisponible (`SERVICE_UNAVAILABLE`) | Proposer de réessayer ultérieurement sans perdre l'état de navigation. |

### 2.2 Conventions de pagination

Format standard DRF `PageNumberPagination` :
```json
{
  "count": 42,
  "next": "http://localhost:8000/api/v1/...?page=2&page_size=25",
  "previous": null,
  "results": []
}
```
Paramètres de requête : `?page=<n>` (base 1) et `?page_size=<m>`.

| Surface API | Défaut `page_size` | Plafond `max_page_size` | Cas particuliers non paginés (attention côté Frontend !) |
|---|---|---|---|
| Dashboard, Vérifications, Webhooks, Usage | **`20`** | **`100`** | `GET .../companies/{id}/members`, `.../invitations`, `.../roles`, `.../api-keys` retournent directement un **tableau JSON `[...]`**. |
| Facturation (`billing/invoices`), Administration interne & Support (`/api/v1/internal/...`) | **`25`** | **`100`** | `GET /api/v1/internal/billing/plans`, `.../rates`, `.../assignments` retournent un **tableau JSON `[...]`**. `GET /api/v1/internal/staff` et `GET /api/v1/internal/companies` retournent **`{ "results": [...] }`** sans `count`/`next`/`previous`. |

### 2.3 Conventions de dates et de périodes UTC (`[from, to)`)
- Toutes les dates retournées par l'API sont au format **ISO-8601 UTC** (ex. `2026-12-26T12:00:00+00:00` ou `Z`). Convertir vers le fuseau local uniquement au moment du rendu visuel dans l'UI.
- Les filtres `from` et `to` acceptent une date `YYYY-MM-DD` (normalisée en UTC à `00:00:00Z`) ou un horodatage ISO-8601 **obligatoirement pourvu d'un fuseau horaire** (les datetimes naïves sans `Z`/`+00:00` sont rejetées en `400`).
- **Intervalle semi-ouvert `[from, to)`** : `from` est inclusif (`>=`), `to` est exclusif (`<`). Exemple : pour couvrir tout le mois de décembre 2026, envoyer `from=2026-12-01` et `to=2027-01-01`.
- **Fenêtre par défaut & plafond** :
  - Sur `/dashboard/summary`, `/dashboard/exports/*` et `/internal/overview` : fenêtre par défaut de **30 derniers jours UTC** si `from`/`to` omis.
  - Plafond strict de **`366` jours** sur `granularity=day` (et sur les exports) : pour des plages plus longues, basculer sur `granularity=month`.
