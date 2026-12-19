# SikaID — Architecture & API v2.2

## Architecture cible
- Backend : Python, Django, Django REST Framework.
- Base : PostgreSQL.
- Tâches asynchrones : Celery + Redis.
- Documents : stockage privé (jamais dossier public).
- Tests : pytest / Django TestCase.
- Documentation : OpenAPI / Swagger.
- Déploiement : Docker Compose au départ.

## Applications Django indicatives
`companies`, `users`, `api_keys`, `verifications`, `documents`, `matching`, `webhooks`, `dashboard`, `usage`, `billing`, `internal_admin`, `audit_logs`, `common`.

## Organisation du code
- Les vues HTTP restent minces : authentifier, valider l'entrée, appeler un service, retourner la réponse.
- La logique métier est placée dans des services dédiés.
- Les tâches Celery orchestrent le travail asynchrone et appellent les services.
- Les intégrations OCR sont isolées derrière un contrat stable.
- Une fonction courte et testable par responsabilité ; pas de gros fichiers monolithiques.

## Pipeline documentaire
1. Le client envoie une requête HTTPS avec API key, images, pays, type, mode et éventuellement `declared_data`.
2. Django authentifie l'entreprise et valide la requête.
3. Les fichiers sont stockés en privé.
4. Une tâche Celery est placée dans Redis.
5. Le worker appelle le moteur documentaire.
6. Le backend compare les champs si le mode est `verification`.
7. Le statut et les résultats sont enregistrés.
8. Un webhook est envoyé si configuré.

## Contrat moteur indicatif
`process_document(front_image, back_image=None, document_type="national_id", country="TG")`

Retour structuré : `extracted_data`, `quality`, `errors`. En phase initiale, un moteur simulé peut être utilisé, à condition d'être clairement identifié comme simulation.

## API principales indicatives
- `POST /api/v1/verifications`
- `GET /api/v1/verifications`
- `GET /api/v1/verifications/{id}`
- `GET /api/v1/dashboard/summary`
- `GET /api/v1/dashboard/usage`
- `GET /api/v1/dashboard/verifications`
- `GET /api/v1/dashboard/activity`
- `GET /api/v1/billing/usage`
- `GET /api/v1/billing/invoices`
- `GET /api/v1/billing/invoices/{id}`
- `GET/POST /api/v1/company/api-keys`
- `GET/POST /api/v1/company/webhooks`

## Modèles métier indicatifs
`Company`, `User`, `Membership`, `Role`, `ApiKey`, `Verification`, `Document`, `ExtractedField`, `WebhookEndpoint`, `WebhookDelivery`, `UsageRecord`, `PricingPlan`, `Invoice`, `InvoiceLine`, `PaymentRecord`, `AuditLog`.

## Règles de comparaison
- `match` : valeur comparable et concordante.
- `mismatch` : valeurs disponibles mais différentes.
- `inconclusive` : donnée absente, illisible ou non comparable.
- Un match textuel ne prouve ni authenticité ni identité.

## Facturation
- `UsageRecord` immuable, idempotent et lié à une vérification.
- Tarifs historisés avec dates d'effet.
- Factures traçables et lignes détaillées.
- Règles contractuelles à définir : demande facturable, doublons, échecs techniques, annulations, devise et taxes.
- Le paiement automatisé peut être reporté.

## Sécurité
Isolation tenant à chaque requête ; API keys hashées ; secrets webhook protégés ; stockage privé ; accès minimal ; rate limits ; audit des actions sensibles ; logs minimisés ; chiffrement et suppression selon politique définie. PostgreSQL et Redis non exposés publiquement.
