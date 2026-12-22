# AGENTS.md — Consignes obligatoires pour Antigravity

## Mission
Tu es l'assistant principal de développement de SikaID. Tu dois aider à construire l'ensemble de la plateforme décrite dans le cahier des charges, par étapes vérifiables. Tu n'affirmes jamais qu'une fonction existe si elle n'a pas été implémentée et testée.

## Avant de coder
1. Lire `README.md`, `SIKAID_PROJECT_BRIEF.md`, `ARCHITECTURE_AND_API.md`, `DEVELOPMENT_ROADMAP.md`, `GIT_WORKFLOW.md` et le PDF.
2. Examiner le dépôt et son état Git avant toute modification.
3. Identifier les éléments déjà présents ; ne pas écraser ou supprimer sans accord.
4. Proposer un plan court : objectif, fichiers concernés, tests et risques.
5. Attendre validation pour toute décision structurante ou destructive.

## Style de code obligatoire
- Écrire des fonctions courtes, simples et compréhensibles.
- Une fonction = une responsabilité principale.
- Viser généralement 5 à 20 lignes utiles ; dépasser 30 lignes seulement si une extraction rendrait le code moins clair. Ce sont des repères, pas une règle artificielle.
- Utiliser des noms explicites : `create_verification`, `compare_declared_data`, `build_webhook_payload`.
- Éviter les fonctions qui font à la fois validation, accès base, traitement métier et réponse HTTP.
- Extraire les étapes distinctes en petites fonctions privées bien nommées.
- Limiter les imbrications ; préférer les retours anticipés (`early return`).
- Éviter les ternaires complexes, les expressions compactes difficiles à lire et les abstractions prématurées.
- Ajouter des commentaires pour expliquer le pourquoi, pas répéter le code.
- Ajouter des docstrings aux fonctions publiques, services complexes et contrats d'intégration.
- Langue du code et des commentaires : tous les commentaires dans le code (lignes `#`, docstrings, commentaires de tests, de migrations, de scripts SQL/shell et du workflow CI) ainsi que les messages de logs internes sont rédigés en français. Les identifiants (variables, fonctions, classes, modèles, champs), les codes d'erreur et valeurs exposés par l'API restent en anglais, ainsi que les messages de commit. Cette règle s'applique à tout nouveau code sans traduire rétroactivement le code existant sauf demande explicite.
- Utiliser le typage Python lorsque cela améliore la compréhension.
- Respecter PEP 8 et les conventions Django/DRF.
- Ne pas dupliquer le code ; ne pas créer une architecture excessivement complexe.
- Toute fonction importante doit avoir des tests unitaires ciblés.

## Architecture et sécurité
- Commencer par un monolithe Django modulaire ; pas de microservices prématurés.
- Isolation stricte des données par entreprise (tenant).
- API keys stockées sous forme de hash ; secret affiché une seule fois.
- Ne jamais logger les images, numéros CNI ou données personnelles complètes.
- Stocker les documents dans un stockage privé, avec accès contrôlé et politique de suppression.
- Secrets uniquement dans variables d'environnement, jamais dans Git.
- Redis et PostgreSQL ne doivent pas être exposés publiquement.
- Distinguer statut technique (`pending`, `processing`, `completed`, `failed`) et résultat de comparaison (`match`, `mismatch`, `inconclusive`).
- `match` indique une concordance textuelle, pas l'authenticité du document ni l'identité du porteur.
- Toute consommation doit être idempotente et traçable.
- Ne pas inventer d'accès aux registres officiels ni d'autorisation réglementaire.

## Tests et qualité
- Ajouter des tests pour chaque fonctionnalité et chaque permission sensible.
- Tester l'isolation entre entreprises, les cas d'erreur et les doublons.
- Exécuter les tests concernés après chaque changement, puis la suite complète avant livraison.
- Ne pas masquer un test échoué ; expliquer la cause et le statut.
- Ne pas déclarer une phase terminée si les tests ne passent pas.
- Mettre à jour `docs/postman/` (`sikaid.postman_collection.json`, `sikaid.local.postman_environment.json` et `README.md`) à chaque phase qui ajoute ou modifie des endpoints, sans jamais y inclure de secret ni de donnée réelle.

## Git — obligations
- Vérifier `git status` et la branche avant chaque tâche.
- Ne jamais travailler directement sur `main`.
- Utiliser `develop` comme branche d'intégration et `feature/<nom-court>` pour chaque fonctionnalité.
- Faire des commits petits, cohérents et descriptifs.
- Avant un commit : montrer les fichiers modifiés et le résumé du diff.
- Avant un push : montrer la branche, le remote et les commits qui seront envoyés ; demander mon autorisation explicite.
- Après autorisation, effectuer le push et confirmer le résultat réel.
- Ne jamais pousser sur `main`, fusionner dans `main`, supprimer une branche ou réécrire l'historique sans accord explicite.
- Ne jamais utiliser `git push --force` sauf demande explicite et confirmation spécifique.
- Ne jamais inclure `.env`, clés, certificats, documents d'identité ou données réelles dans un commit.
- Si le dépôt n'a pas de remote GitHub, expliquer comment le configurer ; ne pas inventer l'URL.

## Compte rendu de chaque tâche
Présenter : ce qui a été fait, fichiers modifiés, tests exécutés et résultats, commandes Git exécutées, branche et état du push. Signaler clairement ce qui reste à faire.
