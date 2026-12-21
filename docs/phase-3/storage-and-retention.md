# Phase 3A — Stockage privé et politique de rétention des documents

## 1. Stockage privé des documents d'identité
- Les documents d'identité (`VerificationDocument`) sont stockés sur le volume privé configuré par `PRIVATE_STORAGE_ROOT` (par défaut `/app/private_storage` dans Docker), **strictement en dehors de `STATIC_ROOT` et `MEDIA_ROOT`**.
- Aucun fichier stocké n'est servi directement par Django ou un serveur statique public ; toute lecture passe exclusivement par le service applicatif cloisonné sur `(company, environment)`.
- Le chemin relatif (`storage_key`) est généré **exclusivement côté serveur** sous la forme :
  `<company_id>/<environment>/<verification_id>/<document_id>.<ext>`
  où `<ext>` découle uniquement du type MIME détecté par signatures *magic bytes* (`jpg`, `png`, `webp`). Le nom de fichier éventuellement transmis par le client n'est jamais utilisé ni persisté.
- Les octets stockés sont exactement les octets reçus après validation (aucun ré-encodage), garantissant la cohérence cryptographique du hash `sha256`.
- Les répertoires créés appliquent le mode `0o700` et les fichiers le mode `0o600`, avec écriture atomique (fichier temporaire dans le dossier cible → `fsync` → `os.replace`) et nettoyage immédiat du fichier orphelin si l'insertion en base échoue.

## 2. Politique de rétention (valeur provisoire)
- La durée de conservation des vérifications et documents est pilotée par la variable de configuration `VERIFICATION_DOCUMENT_RETENTION_DAYS` (défaut actuel : **30 jours**), utilisée pour calculer `Verification.expires_at` à la création.
- **Statut provisoire** : cette valeur de 30 jours est une **valeur technique provisoire**, à confirmer et ajuster avant toute mise en production avec des données réelles selon les obligations légales, réglementaires et contractuelles applicables (protection des données personnelles au Togo / UEMOA, exigences AML/KYC des institutions clientes).
- **Périmètre Phase 3A** : aucune tâche de suppression automatique (Celery Beat / purge planifiée) n'est activée à cette étape ; la purge contrôlée des documents expirés sera intégrée dans une étape ultérieure dédiée.
- En protection des données personnelles, `Verification.company` utilise `on_delete=models.PROTECT` afin d'empêcher la suppression silencieuse d'une entreprise tant que des dossiers de vérification existent.
