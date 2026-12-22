# Webhooks SikaID — Guide d'intégration et sécurité (Phase 6)

Ce document décrit le contrat complet des webhooks sortants de la plateforme **SikaID** : gestion des endpoints, format des événements, signature **HMAC-SHA256**, protection anti-rejeu, protection **anti-SSRF**, politique de nouvelles tentatives (*retries* + *backoff*) et historique des livraisons.

---

## 1. Surfaces API, permissions et cycle de vie

SikaID expose deux surfaces strictement séparées pour les webhooks, toutes **sans slash final** et isolées par entreprise (*tenant*). Toute tentative d'accès à une ressource appartenant à une autre entreprise retourne **`404 Not Found`** (jamais `403`, afin de ne pas divulguer l'existence d'un identifiant).

### 1.1 Surface Dashboard entreprise (`/api/v1/companies/{company_id}/webhooks...`)

- **Authentification** : session Django + protection **CSRF** (`X-CSRFToken` sur toutes les mutations) + **MFA obligatoire**.
- **En-têtes de sécurité** : toutes les réponses incluent `Cache-Control: no-store` et `Pragma: no-cache`.
- **Matrice RBAC** :
  - `webhooks.read` : **Owner**, **Admin**, **Analyst** (lecture des endpoints et de l'historique des livraisons).
  - `webhooks.manage` : **Owner**, **Admin** (création, modification, rotation du secret, suppression logique).
  - **Viewer** : **aucun accès** aux webhooks (`403 Forbidden` sur toutes les routes, lecture comme écriture).

| Méthode | Route | Permission | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/companies/{company_id}/webhooks` | `webhooks.read` | Liste paginée des endpoints (`?environment=`, `?include_deleted=true`). |
| `POST` | `/api/v1/companies/{company_id}/webhooks` | `webhooks.manage` | Crée un endpoint et retourne **`signing_secret` une seule fois**. |
| `GET` | `/api/v1/companies/{company_id}/webhooks/{webhook_id}` | `webhooks.read` | Détail d'un endpoint (sans secret). |
| `PATCH` | `/api/v1/companies/{company_id}/webhooks/{webhook_id}` | `webhooks.manage` | Modifie `url`, `description`, `events` ou `is_active` (re-validation anti-SSRF sur `url`). |
| `DELETE` | `/api/v1/companies/{company_id}/webhooks/{webhook_id}` | `webhooks.manage` | Suppression logique (*soft-delete*, `204 No Content`). |
| `POST` | `/api/v1/companies/{company_id}/webhooks/{webhook_id}/rotate-secret` | `webhooks.manage` | Rotation **immédiate** du secret ; retourne le nouveau **`signing_secret` une seule fois**. |
| `GET` | `/api/v1/companies/{company_id}/webhooks/deliveries` | `webhooks.read` | Historique paginé des livraisons (`?environment=`, `?status=`, `?event_type=`, `?verification_id=`, `?endpoint_id=`). |
| `GET` | `/api/v1/companies/{company_id}/webhooks/deliveries/{delivery_id}` | `webhooks.read` | Détail d'une livraison incluant le payload non-PII envoyé. |

### 1.2 Surface API B2B (`/api/v1/webhooks...`)

- **Authentification** : en-tête `Authorization: Api-Key <secret>` uniquement (aucune session, aucun cookie, aucun CSRF).
- **Scope requis** : `webhooks:read`.
- **Lecture seule** : toute méthode de mutation (`POST`, `PATCH`, `DELETE`) retourne `405 Method Not Allowed`.
- **Isolation par environnement** : une clé `sk_test_*` (`sandbox`) ne voit que les endpoints et livraisons `sandbox` ; une clé `sk_live_*` (`live`) ne voit que `live`.

| Méthode | Route | Scope | Description |
| --- | --- | --- | --- |
| `GET` | `/api/v1/webhooks` | `webhooks:read` | Liste paginée des endpoints de `(company, environment)` de la clé. |
| `GET` | `/api/v1/webhooks/deliveries` | `webhooks:read` | Historique paginé des livraisons (`?status=`, `?event_type=`, `?verification_id=`, `?endpoint_id=`). |
| `GET` | `/api/v1/webhooks/deliveries/{delivery_id}` | `webhooks:read` | Détail d'une livraison (payload non-PII inclus). |

### 1.3 Pagination, filtres et cycle de vie

- **Pagination** : `?page=<n>&page_size=<m>` (défaut `20`, maximum `100`) sur les listes d'endpoints et de livraisons.
- **Validation stricte des filtres** : tout paramètre de filtre invalide (`status`, `event_type`, `verification_id`, `endpoint_id`, `environment`) retourne `400 Bad Request` avec `code: "INVALID_FILTER_PARAMETER"` (jamais `500`).
- **Confidentialité du secret** : le secret `whsec_...` est chiffré au repos par une clé Fernet dédiée (`WEBHOOK_SECRET_ENCRYPTION_KEYS`), affiché **uniquement** dans la réponse de création (`POST .../webhooks`) et de rotation (`POST .../rotate-secret`), et **jamais** dans les listes, détails, `PATCH`, `AuditLog` ou journaux applicatifs.
- **Rotation immédiate** : `POST .../rotate-secret` remplace immédiatement le secret actif sans période de grâce ; les livraisons suivantes sont signées exclusivement avec le nouveau secret.
- **Suppression logique (*soft-delete*)** : `DELETE .../webhooks/{webhook_id}` marque l'endpoint comme supprimé (`deleted_at` renseigné, `is_active = false`). Les livraisons `pending` restantes ne sont plus envoyées (basculées en `failed` / `WEBHOOK_ENDPOINT_DISABLED`), **l'historique des livraisons reste consultable**, et l'URL `(company, environment, url)` peut être recréée ultérieurement.
- **Quotas et environnement** : limite par défaut de `10` endpoints non supprimés par `(company, environment)` (`WEBHOOK_MAX_ENDPOINTS_PER_ENV`, `409 Conflict` au-delà). Une entreprise au statut `sandbox` ne peut pas créer d'endpoint `live` (`400 LIVE_WEBHOOK_FORBIDDEN_IN_SANDBOX`).

---

## 2. Événements et format du payload (zéro PII)

### 2.1 Événements émis

- `verification.completed` : la vérification a atteint le statut technique terminal `completed`.
- `verification.failed` : la vérification a atteint le statut technique terminal `failed`.

Les environnements sont strictement cloisonnés : une vérification `sandbox` ne déclenche jamais un endpoint `live`, et inversement.

### 2.2 Exemple de payload JSON (liste blanche stricte, 100 % fictif)

Le payload est sérialisé en JSON canonique UTF-8 (`sort_keys=True`, sans espaces superflus) et ne contient **aucune donnée personnelle** (ni image, ni numéro de CNI, ni nom/prénom, ni date de naissance, ni donnée déclarée ou extraite) :

```json
{
  "api_version": "0.1.0",
  "created_at": "2026-12-22T18:00:00+00:00",
  "data": {
    "comparison_result": "match",
    "completed_at": "2026-12-22T18:00:00+00:00",
    "country": "TG",
    "document_type": "national_id",
    "error_code": null,
    "external_reference": "demo-order-0001",
    "failed_at": null,
    "field_verdicts": {
      "date_of_birth": "match",
      "document_number": "match",
      "first_names": "match",
      "last_name": "match"
    },
    "is_simulated": false,
    "mode": "verification",
    "status": "completed",
    "verification_id": "11111111-2222-3333-4444-555555555555"
  },
  "environment": "sandbox",
  "event_id": "a9b8c7d6-e5f4-5a3b-9c2d-1e0f9a8b7c6d",
  "event_type": "verification.completed"
}
```

> **Note métier importante** : le verdict `comparison_result = "match"` (et les verdicts par champ) indique uniquement une **concordance textuelle** entre les données extraites du document et les données déclarées. Il ne constitue ni une preuve d'authenticité du document ni une certification de l'identité physique du porteur.

---

## 3. En-têtes HTTP, signature HMAC-SHA256 et protection anti-rejeu

### 3.1 En-têtes envoyés sur chaque requête `POST`

| En-tête | Exemple | Description |
| --- | --- | --- |
| `Content-Type` | `application/json; charset=utf-8` | Corps JSON canonique UTF-8. |
| `User-Agent` | `SikaID-Webhooks/1.0` | Agent client SikaID. |
| `X-SikaID-Event` | `verification.completed` | Type d'événement déclencheur. |
| `X-SikaID-Delivery-Id` | `7c1c...` (UUID) | Identifiant unique de la livraison côté SikaID. |
| `X-SikaID-Timestamp` | `1766426400` | Horodatage Unix UTC en secondes (entier). |
| `X-SikaID-Signature` | `t=1766426400,v1=9f4a...` | Horodatage et signature hexadécimale HMAC-SHA256 (`v1`). |

### 3.2 Construction de la signature et tolérance anti-rejeu (5 minutes)

1. La chaîne signée est exactement la concaténation en octets :
   ```text
   <timestamp>.<raw_body>
   ```
   où `<timestamp>` est l'entier ASCII (`X-SikaID-Timestamp` / paramètre `t=` de `X-SikaID-Signature`) et `<raw_body>` correspond aux **octets bruts exacts du corps HTTP reçu** (ne jamais parser puis re-sérialiser le JSON avant vérification).
2. La signature `v1` est `HMAC-SHA256(key=signing_secret.encode("utf-8"), msg=signed_payload).hexdigest()`.
3. **Tolérance anti-rejeu recommandée : 5 minutes (`300` secondes)** sur `X-SikaID-Timestamp` :
   - Vérifier que `X-SikaID-Timestamp` est un entier valide et **identique** au champ `t=` présent dans `X-SikaID-Signature`.
   - Rejeter la requête si `abs(now_unix - timestamp) > 300` (protège à la fois contre les rejeux d'anciens webhooks `> 5 min` et les horodatages futurs abusifs `> 5 min`).
   - Comparer la signature attendue et la signature reçue en **temps constant** (`hmac.compare_digest`).
4. **Idempotence côté récepteur** : enregistrer `event_id` (ou `X-SikaID-Delivery-Id`) déjà traités pour ignorer proprement toute redélivrance après incident réseau.

### 3.3 Exemple complet de vérification de signature en Python

Cet exemple n'utilise que la bibliothèque standard Python (`hashlib`, `hmac`, `time`) et est vérifié automatiquement par la suite de tests SikaID :

```python
import hashlib
import hmac
import time

DEFAULT_TOLERANCE_SECONDS = 300  # Fenêtre anti-rejeu de 5 minutes


def verify_sikaid_webhook(
    raw_body: bytes,
    signing_secret: str,
    signature_header: str,
    timestamp_header: str | None = None,
    *,
    tolerance_seconds: int = DEFAULT_TOLERANCE_SECONDS,
    now: int | None = None,
) -> bool:
    """Vérifie la signature HMAC-SHA256 et la tolérance anti-rejeu (5 min) d'un webhook SikaID."""
    if not isinstance(raw_body, (bytes, bytearray)) or not signing_secret:
        return False
    if not isinstance(signature_header, str) or not signature_header.strip():
        return False

    # Analyse canonique de l'en-tête "t=<unix_ts>,v1=<hex_hmac>".
    parts: dict[str, str] = {}
    for item in signature_header.split(","):
        key, sep, value = item.strip().partition("=")
        if not sep or not key or not value:
            return False
        parts[key] = value

    raw_ts = parts.get("t")
    provided_sig = parts.get("v1")
    if not raw_ts or not provided_sig:
        return False

    # Si X-SikaID-Timestamp est fourni, il doit correspondre exactement au champ t=.
    if timestamp_header is not None and timestamp_header.strip() != raw_ts:
        return False

    try:
        timestamp = int(raw_ts)
    except ValueError:
        return False

    # Rejet des webhooks expirés (> 5 min) ou horodatés trop loin dans le futur (> 5 min).
    current_ts = int(time.time()) if now is None else int(now)
    if abs(current_ts - timestamp) > max(0, int(tolerance_seconds)):
        return False

    # Signature calculée sur les octets bruts exacts reçus (jamais sur du JSON ré-encodé).
    signed_payload = f"{timestamp}.".encode("ascii") + bytes(raw_body)
    expected_sig = hmac.new(
        signing_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()
    return hmac.compare_digest(provided_sig, expected_sig)
```

---

## 4. Protection anti-SSRF et sécurité réseau

Toutes les URL webhook sont validées à la création (`POST`), à la modification (`PATCH`) **et** à nouveau au moment de chaque tentative de livraison :

1. **Schéma et port stricts** : uniquement `https://` (`WEBHOOK_HTTPS_REQUIRED`) sur le **port `443`** (`WEBHOOK_PORT_FORBIDDEN`). Les identifiants dans l'URL (`user:pass@`), les fragments (`#...`), les caractères de contrôle et les URL dépassant `512` caractères sont rejetés (`INVALID_WEBHOOK_URL`).
2. **Hôtes et adresses IP interdits** :
   - Noms d'hôtes locaux/internes (`localhost`, `localhost.localdomain`, suffixes `.localhost`, `.local`, `.internal`).
   - Notations IPv4 obfusquées (décimale, octale, hexadécimale ou abrégée).
   - Adresses IP non publiques routables : privées RFC 1918 / ULA IPv6, loopback (`127.0.0.0/8`, `::1`), non spécifiées (`0.0.0.0`, `::`), link-local (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), multicast, réservées et IPv4 mappées en IPv6 (`::ffff:127.0.0.1`).
   - Résolution multi-IP : si un nom d'hôte résout vers plusieurs adresses dont **au moins une** n'est pas publique, la cible est intégralement rejetée.
3. **Protection contre le *DNS rebinding* par épinglage IP** : après résolution et validation DNS, le client HTTP (`httpx`) se connecte directement à l'adresse IP publique validée tout en préservant l'en-tête HTTP `Host` d'origine et le nom d'hôte TLS **SNI** (`extensions={"sni_hostname": hostname}`) pour la validation stricte du certificat serveur.
4. **Aucune redirection et aucun proxy d'environnement** : `follow_redirects=False` (toute réponse `3xx` entraîne un échec définitif `WEBHOOK_REDIRECT_REJECTED`) et `trust_env=False`.
5. **Exception dev/test impossible en production** : le réglage `WEBHOOK_ALLOW_INSECURE_URLS` (permettant HTTP / ports non-443 / IP privées en développement local ou tests automatisés) est **strictement interdit en production** (`config/settings/prod.py` lève `ImproperlyConfigured` au démarrage s'il est activé).
6. **Journaux sans données sensibles** : les loggers `httpx` et `httpcore` sont configurés au niveau `WARNING` et les logs applicatifs ne journalisent jamais le secret, le payload ni l'URL complète (chemin/query).

---

## 5. Livraison asynchrone, politique de retries, backoff et rattrapage

### 5.1 Fiabilité, idempotence et isolation

- **Déclenchement résilient** : les livraisons sont créées lors de la transition terminale d'une vérification (`completed` ou `failed`) et enfilées uniquement après commit PostgreSQL via `transaction.on_commit`. Une défaillance du sous-système webhook est journalisée sans jamais faire échouer la vérification.
- **Idempotence forte** : `event_id` est dérivé de manière déterministe (`UUIDv5`) par `(verification_id, event_type)` et protégé par contrainte d'unicité `(endpoint, event_id)`.
- **Concurrence sans doublon** : chaque worker acquiert la livraison sous verrou `SELECT FOR UPDATE SKIP LOCKED` avec garde `next_retry_at` et *fencing* sur `attempt_count`.
- **Tâche Celery minimale** : la tâche `apps.webhooks.tasks.deliver_webhook` (file `webhooks`, `acks_late=True`, `reject_on_worker_lost=True`) ne reçoit **que `delivery_id`** (jamais de secret, payload ni URL dans Redis).
- **Aucun corps de réponse client stocké** : seules les métadonnées techniques (`last_http_status`, `last_error_code`, `last_duration_ms`) sont conservées dans `WebhookDelivery`.

### 5.2 Classification des réponses et politique de retries

| Résultat de la tentative | Statut final / transition | Nouvelle tentative ? | Code enregistré (`last_error_code`) |
| --- | --- | --- | --- |
| HTTP `2xx` | `succeeded` | Non | `""` |
| HTTP `3xx` | `failed` (immédiat) | Non | `WEBHOOK_REDIRECT_REJECTED` |
| HTTP `408`, `429`, `5xx` | `pending` (si tentatives restantes) sinon `failed` | **Oui** | `HTTP_<status>` (ou `WEBHOOK_MAX_ATTEMPTS_EXCEEDED` au plafond) |
| Timeout (`WEBHOOK_REQUEST_TIMEOUT_SECONDS`, défaut `10 s`) | `pending` sinon `failed` | **Oui** | `WEBHOOK_TIMEOUT` |
| Erreur réseau / TLS / connexion | `pending` sinon `failed` | **Oui** | `WEBHOOK_NETWORK_ERROR` |
| Autres HTTP `4xx` (`400`, `401`, `403`, `404`, `410`, `422`, etc.) | `failed` (immédiat) | Non | `HTTP_<status>` |
| Rejet anti-SSRF / DNS invalide | `failed` (immédiat) | Non | `WEBHOOK_URL_FORBIDDEN` / `WEBHOOK_HTTPS_REQUIRED` / `WEBHOOK_PORT_FORBIDDEN` / `WEBHOOK_DNS_RESOLUTION_FAILED` |
| Endpoint désactivé ou soft-deleted | `failed` (immédiat) | Non | `WEBHOOK_ENDPOINT_DISABLED` |

### 5.3 Backoff exponentiel borné avec jitter et rattrapage Beat

- **Formule de délai** (après la tentative `attempt` ≥ 1, jusqu'au plafond `WEBHOOK_MAX_DELIVERY_ATTEMPTS`, défaut `5`) :
  ```text
  raw_delay = min(base_delay * 2^(attempt - 1), max_delay)
  delay     = clamp(round(raw_delay * uniform(0.8, 1.2)), 1, max_delay)
  ```
  Avec les valeurs par défaut (`base_delay = 15 s`, `max_delay = 3600 s`), les délais indicatifs avant jitter sont `15 s`, `30 s`, `60 s`, `120 s` (avec variation aléatoire `±20 %` pour éviter les pics synchronisés). Le countdown Celery ajoute `+1 s` de marge par rapport à `next_retry_at`.
- **Rattrapage périodique Celery Beat** (`apps.webhooks.tasks.recover_stalled_webhook_deliveries`, file `maintenance`, toutes les `120 s` par défaut) :
  - ré-enfile (ou échoue si le plafond est atteint) les livraisons bloquées en `delivering` au-delà de `WEBHOOK_STALE_DELIVERING_SECONDS` (`300 s`),
  - ré-enfile les livraisons `pending` échues (`next_retry_at <= now`),
  - récupère les livraisons `pending` orphelines (ex. crash avant `on_commit` ou broker indisponible) au-delà de `WEBHOOK_STALE_PENDING_SECONDS` (`300 s`).

---

## 6. Variables d'environnement associées (noms uniquement)

Les valeurs réelles ne doivent jamais être versionnées dans Git (voir `.env.example` pour le modèle local) :

- `WEBHOOK_SECRET_ENCRYPTION_KEYS` : dictionnaire JSON versionné de clés Fernet dédiées au chiffrement au repos des secrets webhook.
- `WEBHOOK_SECRET_ACTIVE_KEY_VERSION` : version active de la clé Fernet (défaut `1`).
- `WEBHOOK_ALLOW_INSECURE_URLS` : booléen dev/test uniquement (défaut `False`, **interdit en production**).
- `WEBHOOK_REQUEST_TIMEOUT_SECONDS` : timeout HTTP sortant en secondes (défaut `10.0`).
- `WEBHOOK_MAX_DELIVERY_ATTEMPTS` : plafond cumulé de tentatives par livraison (défaut `5`).
- `WEBHOOK_RETRY_BASE_DELAY_SECONDS` : délai initial de backoff en secondes (défaut `15`).
- `WEBHOOK_RETRY_MAX_DELAY_SECONDS` : plafond du délai de backoff en secondes (défaut `3600`).
- `WEBHOOK_STALE_DELIVERING_SECONDS` : seuil de détection d'une livraison bloquée en `delivering` (défaut `300`).
- `WEBHOOK_STALE_PENDING_SECONDS` : seuil de rattrapage d'une livraison `pending` orpheline (défaut `300`).
- `WEBHOOK_RECOVERY_INTERVAL_SECONDS` : fréquence de la tâche Beat de rattrapage (défaut `120.0`).
- `WEBHOOK_TIMESTAMP_TOLERANCE_SECONDS` : tolérance anti-rejeu documentée et utilisée par défaut (défaut `300`).
- `WEBHOOK_MAX_ENDPOINTS_PER_ENV` : quota d'endpoints actifs/non supprimés par `(company, environment)` (défaut `10`).
