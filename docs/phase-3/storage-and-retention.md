# Phase 3A — Stockage privé et politique de rétention des documents

## 1. Stockage privé des documents d'identité
- Les documents d'identité (`VerificationDocument`) sont stockés sur le volume privé configuré par `PRIVATE_STORAGE_ROOT` (par défaut `/app/private_storage` dans Docker), **strictement en dehors de `STATIC_ROOT` et `MEDIA_ROOT`**.
- Aucun fichier stocké n'est servi directement par Django ou un serveur statique public ; toute lecture passe exclusivement par le service applicatif cloisonné sur `(company, environment)`.
- Le chemin relatif (`storage_key`) est généré **exclusivement côté serveur** sous la forme :
  `<company_id>/<environment>/<verification_id>/<document_id>.<ext>`
  où `<ext>` découle uniquement du type MIME détecté par signatures *magic bytes* (`jpg`, `png`, `webp`). Le nom de fichier éventuellement transmis par le client n'est jamais utilisé ni persisté.
- Les octets stockés sont exactement les octets reçus après validation (aucun ré-encodage), garantissant la cohérence cryptographique du hash `sha256`.
- Les répertoires créés appliquent le mode `0o700` et les fichiers le mode `0o600`, avec écriture atomique (fichier temporaire dans le dossier cible → `fsync` → `os.replace`) et nettoyage immédiat du fichier orphelin si l'insertion en base échoue.

## 2. Politique de rétention et purge automatique (valeur provisoire)
- La durée de conservation des documents d'identité est pilotée par la variable `VERIFICATION_DOCUMENT_RETENTION_DAYS` (défaut actuel : **30 jours**), utilisée pour calculer `Verification.expires_at` à la création.
- **Statut provisoire** : cette durée de **30 jours** est une **valeur technique provisoire**, à confirmer juridiquement avant toute mise en production avec des données réelles.
- **Purge périodique activée en Phase 4B et étendue en Phase 5B** (`apps.verifications.tasks.purge_expired_verification_documents`, planifiée par `celery_beat` sur la file `maintenance`) :
  - sélectionne par lots (`VERIFICATION_PURGE_BATCH_SIZE`) les vérifications dont `expires_at <= now` et `documents_purged_at IS NULL`, en **excluant strictement** celles en statut `processing` ;
  - supprime les **fichiers physiques sur disque avant** de supprimer les lignes `VerificationDocument` en base (en cas d'erreur disque, les lignes DB sont conservées pour reprise au passage suivant) ;
  - **conserve la ligne `Verification`** (statut, horodatages, code d'erreur, `comparison_result`, `field_verdicts`, `engine_metadata` en liste blanche, historique d'audit) et renseigne `Verification.documents_purged_at` ;
  - **filet de sécurité Phase 5B pour `declared_data_encrypted`** : en fonctionnement normal, `declared_data_encrypted` (chiffré au repos avec clé Fernet versionnée dédiée `VERIFICATION_DATA_ENCRYPTION_KEYS`) est effacé atomiquement dès le passage à un état final (`completed` ou `failed`, garanti par la contrainte PostgreSQL `ck_verif_decl_erased_terminal`). Si une vérification expire sans jamais atteindre d'état final, la purge efface aussi `declared_data_encrypted` et `declared_data_key_version` dans la même transaction ;
  - est strictement **idempotente** et journalise chaque purge dans `AuditLog` (`verification.documents_purged`) avec des compteurs/booléens uniquement (`deleted_documents_count`, `deleted_files_count`, `declared_data_purged` — **aucune PII, aucune `storage_key`, aucun `sha256`**).
- En protection des données personnelles, `Verification.company` utilise `on_delete=models.PROTECT` afin d'empêcher la suppression silencieuse d'une entreprise tant que des dossiers de vérification existent.

## 3. Points juridiques et réglementaires à confirmer avant mise en production
Avant tout traitement de données réelles en production, valider formellement avec le conseil juridique / DPO :
1. **Durée exacte de conservation des images brutes** (30 jours par défaut actuellement vs durée plus courte après traitement ou durée imposée par les clients) au regard de la législation togolaise sur la protection des données à caractère personnel (Loi n° 2019-014 / IPDCP) et des règles UEMOA.
2. **Durée de conservation différenciée** entre les pièces d'identité (images brutes purgées), les métadonnées et verdicts non-PII de `Verification` conservés après purge, et les journaux `AuditLog` (obligations de preuve et exigences AML/KYC des institutions clientes).
3. **Encadrement contractuel B2B** (clauses sous-traitant / responsable de traitement, information des personnes concernées, modalités de purge anticipée sur demande client).
