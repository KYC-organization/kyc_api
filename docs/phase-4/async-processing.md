# Phase 4 — Traitement asynchrone (Celery, Redis, statuts, rattrapage et purge)

## 1. Vue d'ensemble et périmètre
La Phase 4 met en place la chaîne asynchrone complète de traitement des vérifications sans introduire d'OCR ni d'IA réels (réservés à la Phase 5) :
- **Déclenchement** : après création d'une `Verification` (`POST /api/v1/verifications`), la tâche `apps.verifications.tasks.process_verification` est publiée uniquement dans un callback `transaction.on_commit(...)` avec le seul `verification_id` (UUID, aucune donnée personnelle dans le broker Redis).
- **Moteur simulé** : `SimulatedDocumentEngine` implémente le protocole `DocumentProcessingEngine` de manière déterministe (`is_simulated=True`), sans lire le contenu des images au-delà du contrat d'octets non vides. Son résultat n'est **ni persisté en base, ni loggé, ni mis en cache** (`ignore_result=True`).
- **Exposition API (`GET /api/v1/verifications/{id}`)** : expose uniquement `status`, `error_code` (`str | null`), `processing_started_at`, `completed_at`, `failed_at` (jamais de message d'exception brut, jamais de données extraites, jamais de `storage_key` ni `sha256`).

## 2. Machine à états, fencing et plafond unique
Transitions autorisées et garanties par contraintes PostgreSQL (`ck_verif_state_pending`, `ck_verif_state_processing`, `ck_verif_state_completed`, `ck_verif_state_failed`) :
- `pending -> processing` : acquisition atomique via `SELECT ... FOR UPDATE SKIP LOCKED`, incrément de `processing_attempts` et enregistrement `AuditLog(verification.processing_started)`.
- `processing -> completed` / `processing -> failed` / `processing -> pending` : toutes les transitions sortantes sont protégées par **fencing sur `(status='processing', processing_attempts=expected_attempt)`**, empêchant un worker lent ou périmé d'écraser une tentative plus récente.
- **Cycle de vie de `declared_data_encrypted` (Phase 5B)** : conservé chiffré pendant `pending` et `processing` (indispensable aux retries Celery et au rattrapage Beat), puis effacé atomiquement (`declared_data_encrypted = ""`, `declared_data_key_version = NULL`) dans la **même transaction** que la finalisation `completed` ou `failed` (contrainte PostgreSQL `ck_verif_decl_erased_terminal`). Les valeurs extraites du moteur sont comparées uniquement en mémoire vive et jamais persistées.
- **Précondition stricte** : le recto et le verso doivent exister en base (isolation tenant `(company, environment)`) et sur disque avant tout appel moteur ; sinon transition vers `failed` (`MISSING_REQUIRED_DOCUMENTS` ou `DOCUMENT_FILE_MISSING`).
- **Plafond unique `VERIFICATION_MAX_PROCESSING_ATTEMPTS`** (défaut : `4`) : borne le nombre total cumulé de tentatives entre les retries Celery (backoff exponentiel borné) et les rattrapages périodiques Beat. Au plafond, la vérification passe en `failed` (`PROCESSING_MAX_ATTEMPTS_EXCEEDED`, ou `PROCESSING_TIMEOUT` en cas de `SoftTimeLimitExceeded`).

## 3. Fiabilité Celery, comportement après crash et files dédiées
- **Sérialisation** : JSON uniquement (`CELERY_TASK_SERIALIZER = "json"`, `CELERY_ACCEPT_CONTENT = ["json"]`).
- **Files dédiées** :
  - `verifications` : `apps.verifications.tasks.process_verification`
  - `maintenance` : `apps.verifications.tasks.recover_stalled_verifications`, `apps.verifications.tasks.purge_expired_verification_documents`, `apps.users.tasks.purge_expired_consumed_mfa_challenges`
  - `default` : file par défaut
- **Paramètres de fiabilité** :
  - `CELERY_TASK_ACKS_LATE = True` et `CELERY_TASK_REJECT_ON_WORKER_LOST = True` ;
  - `CELERY_WORKER_PREFETCH_MULTIPLIER = 1` ;
  - `VERIFICATION_TASK_SOFT_TIME_LIMIT = 60` s / `VERIFICATION_TASK_TIME_LIMIT = 120` s ;
  - `CELERY_BROKER_VISIBILITY_TIMEOUT = 3600` s : strictement supérieur à la durée maximale cumulée d'une tâche et de ses retries (vérifié par test automatisé).
- **Comportement fail-safe après crash worker** : si un worker meurt brutalement pendant `processing`, un éventuel message redélivré qui trouve la ligne en `processing` l'ignore sans double traitement. Une fois `VERIFICATION_STALE_PROCESSING_SECONDS` écoulé, `recover_stalled_verifications` reprend la ligne avec fencing et dans la limite du plafond unique.

## 4. Rattrapage périodique et purge de rétention
- **Rattrapage (`recover_stalled_verifications`)** :
  - vérifications bloquées en `processing` au-delà de `VERIFICATION_STALE_PROCESSING_SECONDS` (défaut `300` s) : retour en `pending` + ré-enfilement après `COMMIT` (ou `failed` `PROCESSING_MAX_ATTEMPTS_EXCEEDED` si le plafond est atteint) ;
  - vérifications restées en `pending` au-delà de `VERIFICATION_STALE_PENDING_SECONDS` (défaut `300` s, ex. panne Redis au `POST`) : ré-enfilement après `COMMIT` avec rafraîchissement de `updated_at` pour éviter les tempêtes de ré-enfilement.
- **Purge de rétention (`purge_expired_verification_documents`)** :
  - voir [docs/phase-3/storage-and-retention.md](../phase-3/storage-and-retention.md) ;
  - la durée de **30 jours** (`VERIFICATION_DOCUMENT_RETENTION_DAYS`) reste **provisoire** et doit être confirmée juridiquement avant toute mise en production avec des données réelles.

## 5. Règles d'exploitation Docker / déploiement
- **Instance unique de `celery_beat`** : une seule instance `celery_beat` doit tourner par environnement (aucun scaling horizontal de `celery_beat` sans mécanisme de verrouillage distribué). Le fichier de planning local utilise `--schedule=/tmp/celerybeat-schedule`.
- **Matrice des montages `private_storage`** :

| Service | Montage `private_storage` | Justification |
| --- | --- | --- |
| `web` | Oui (`/app/private_storage`) | Écriture atomique des documents lors de `POST /api/v1/verifications` |
| `celery_worker` | Oui (`/app/private_storage`) | Lecture des documents lors du traitement et suppression disque lors de la purge |
| `celery_beat` | **Non** | Ne fait que publier des messages périodiques vers Redis ; aucun accès disque requis |
| `db` / `redis` | **Non** | Stockage interne uniquement sur le réseau privé `sikaid_internal` |

## 6. Stratégie de tests
- **Tests rapides déterministes sur PostgreSQL 16** (`tests/test_verifications_processing.py`, `tests/test_verifications_maintenance.py`, `tests/test_settings_and_celery.py`) : machine à états, concurrence multi-threads réelle sur PostgreSQL, fencing, retries + plafond unique, rattrapage après crash simulé, purge de rétention (ordre disque avant DB, protection `processing`, idempotence, zéro PII), cohérence `visibility_timeout`.
- **Test d'intégration avec vrai worker Celery** (`@pytest.mark.celery_worker` dans `tests/test_verifications_maintenance.py`) : démarre un vrai processus `celery -A config worker --pool=solo -Q verifications` connecté à une base Redis dédiée (DB `15`) et à la base de test PostgreSQL 16, exécute un flux complet `POST -> on_commit -> Redis -> worker -> PostgreSQL -> GET` avec délai strictement borné et arrêt garanti dans `finally`.
