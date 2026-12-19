# SikaID — Project Brief v2.2

## Vision
SikaID est une plateforme B2B KYC destinée aux banques, fintechs et institutions financières. Elle combine une API développeur, des moteurs de vérification et des interfaces de gestion. Lancement initial au Togo, avec extension régionale progressive.

## Périmètre global
1. API REST, API keys, documentation, quotas et webhooks.
2. Vérification documentaire : qualité image, OCR, extraction et comparaison.
3. Dashboard client : activité, dossiers, utilisateurs/rôles, API keys, webhooks, rapports, consommation et factures.
4. Facturation : unités, plans, tarifs, relevés, factures et suivi des paiements.
5. Administration interne SikaID : entreprises, offres, tarifs, factures, support et activité globale.
6. Évolutions ultérieures : biométrie, selfie, liveness, antifraude avancée, KYB/AML et sources officielles autorisées.

## MVP documentaire
- CNI togolaise recto/verso.
- `extraction` : extraire les champs lisibles.
- `verification` : extraire puis comparer avec `declared_data`.
- Résultat par champ : `match`, `mismatch`, `inconclusive`.
- Statut technique distinct : `pending`, `processing`, `completed`, `failed`.
- OCR non assimilable à une preuve d'authenticité ou de titularité.

## Endpoint principal
`POST /api/v1/verifications`

## Principes produit
- La décision finale d'acceptation KYC appartient à l'institution cliente.
- API et dashboard sont complémentaires.
- Dashboard client et administration interne sont deux espaces distincts.
- Utiliser des données synthétiques jusqu'à validation des obligations applicables.
- Les règles de facturation doivent être convenues contractuellement.
