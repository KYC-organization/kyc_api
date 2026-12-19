# SikaID — Workflow Git et GitHub

## Branches
- `main` : version stable ; aucune modification directe.
- `develop` : intégration des fonctionnalités testées.
- `feature/<nom>` : nouvelle fonctionnalité.
- `fix/<nom>` : correction ciblée.
- `docs/<nom>` : documentation seule.

## Cycle d'une fonctionnalité
1. `git status` et vérifier la branche.
2. Mettre `develop` à jour.
3. Créer `feature/<nom-court>` depuis `develop`.
4. Modifier le code en petites étapes.
5. Exécuter les tests et vérifier `git diff`.
6. Faire un commit clair.
7. Demander validation avant le push.
8. Après autorisation, pousser la branche et ouvrir une Pull Request vers `develop`.
9. Vérifier CI et revue avant fusion.
10. Fusionner `develop` vers `main` uniquement après validation explicite.

## Exemples de commandes
```bash
git status
git switch develop
git pull origin develop
git switch -c feature/authentication
git diff
git add .
git commit -m "feat(auth): add API key authentication"
git push -u origin feature/authentication
```

## Convention de commits
- `feat:` nouvelle fonctionnalité
- `fix:` correction
- `docs:` documentation
- `test:` tests
- `refactor:` amélioration interne sans changement fonctionnel
- `chore:` maintenance/configuration

Exemples :
- `feat(verification): add document upload endpoint`
- `test(matching): cover inconclusive fields`
- `fix(billing): prevent duplicate usage records`

## Sécurité et précautions
- Ne jamais committer `.env`, tokens, clés privées, certificats, images CNI ou données personnelles.
- Vérifier `git status --short` et `git diff --staged` avant commit.
- Ne pas utiliser `git push --force` sans demande et confirmation spécifiques.
- Ne jamais pousser automatiquement sur `main`.
- Avant un push, afficher remote, branche et commits concernés, puis obtenir l'autorisation de l'utilisateur.
- Antigravity peut exécuter les commandes si son terminal et ses autorisations le permettent ; il doit rapporter le résultat réel et ne jamais prétendre qu'un push a réussi sans confirmation Git.
