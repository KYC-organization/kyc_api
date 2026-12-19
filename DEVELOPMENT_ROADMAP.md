# SikaID — Development Roadmap v2.2

## Phases
1. Cadrage du dépôt, environnement Python, Django, PostgreSQL, Docker et Git.
2. Entreprises, utilisateurs, rôles, API keys, permissions et isolation multi-tenant.
3. API de vérification, validation des entrées et stockage privé.
4. Redis, Celery, workers et gestion des statuts.
5. Contrat moteur, moteur simulé, intégration OCR et comparaison.
6. Webhooks, signatures, retries et historique.
7. Consommation : UsageRecord, idempotence et agrégations.
8. Dashboard client : API backend puis interface frontend.
9. Facturation : plans, règles de comptage, relevés et factures.
10. Administration interne : entreprises, offres, tarifs, factures et support.
11. Sécurité, tests de bout en bout, documentation OpenAPI, déploiement et supervision.
12. Évolutions séparées : biométrie/liveness, antifraude, KYB/AML et sources officielles autorisées.

## Critères de fin de phase
Une phase est terminée lorsque :
- le code est lisible et documenté au bon niveau ;
- les fonctions restent courtes et focalisées ;
- les tests ciblés passent ;
- les permissions et l'isolation sont testées ;
- les migrations sont vérifiées ;
- la documentation est mise à jour ;
- les changements sont commités sur une branche dédiée ;
- le push est effectué seulement après autorisation.

## Rappel
Le périmètre global est plus large que le MVP documentaire. Ne pas annoncer une date de plateforme complète à partir du seul planning du MVP. Ne pas développer biométrie ou connexions officielles sans étude et autorisations adaptées.
