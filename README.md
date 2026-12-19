# SikaID — Kit projet v2.2

Ce kit sert de référence à Antigravity et aux développeurs pour construire progressivement la plateforme SikaID.

## Fichiers
- `Cahier_des_charges_SikaID_Backend_v2_2.pdf` : spécifications fonctionnelles et techniques.
- `AGENTS.md` : règles impératives pour l'agent IA, le style de code et Git.
- `SIKAID_PROJECT_BRIEF.md` : vision, périmètre et MVP.
- `ARCHITECTURE_AND_API.md` : architecture, pipeline et API.
- `DEVELOPMENT_ROADMAP.md` : phases de réalisation.
- `GIT_WORKFLOW.md` : branches, commits, push et Pull Requests.

## Principes v2.2
1. Fonctions courtes, lisibles, avec une seule responsabilité.
2. Code compréhensible et expliqué ; éviter les abstractions inutiles.
3. Développement par petites fonctionnalités testées.
4. Git structuré : branches `feature/*`, commits explicites, push contrôlé.
5. Aucune publication sur `main` sans autorisation explicite.

Le kit décrit le projet cible. Il ne signifie pas que les fonctionnalités sont déjà développées.

---

## Démarrage — Socle technique (Phase 1)

### Prérequis
- **Python 3.12** (environnement virtuel `.venv`).
- **Docker Desktop** (pour exécuter PostgreSQL, Redis, Django et Celery de manière reproductible).

### 1. Environnement virtuel Python 3.12 (Windows / PowerShell)
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements-dev.txt
```

### 2. Configuration des variables d'environnement
Copier `.env.example` vers `.env` et renseigner des valeurs locales sûres (ne jamais committer `.env`) :
```powershell
Copy-Item .env.example .env
```

### 3. Lancer la stack complète avec Docker Compose
PostgreSQL et Redis restent strictement sur le réseau interne Docker (`sikaid_internal`) et ne sont pas exposés publiquement. Seule l'API Django est liée sur `127.0.0.1:8000`.
```powershell
docker compose up --build
```

Appliquer les migrations dans le conteneur `web` :
```powershell
docker compose exec web python manage.py migrate
```

### 4. Lancer les vérifications et tests en local
Les tests utilisent `config.settings.test` (PostgreSQL si `DATABASE_URL` est défini, sinon SQLite en mémoire pour les tests unitaires rapides ; Celery en mode `eager`).

```powershell
# Vérification système Django et détection de migrations manquantes
python manage.py check --settings=config.settings.test
python manage.py makemigrations --check --dry-run --settings=config.settings.test

# Suite de tests pytest
pytest

# Vérification du style PEP 8 / lint
ruff check .
```

### 5. Endpoints disponibles (Phase 1)
- `GET /api/v1/health` : état de l'API et de la connexion base de données (`200` ou `503`).
- `GET /api/schema/` : schéma OpenAPI 3 généré par `drf-spectacular`.
- `GET /api/docs/` : interface Swagger UI.
- `GET /api/redoc/` : interface ReDoc.

