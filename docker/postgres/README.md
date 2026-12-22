# Provisionnement des rôles PostgreSQL 16 (SikaID)

Les scripts de ce dossier provisionnent de manière idempotente :
- `sikaid_migrator` (`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`)
- `sikaid_app` (`LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT`, `USAGE` uniquement sur `public`, `SELECT` uniquement sur `django_migrations`, `SELECT, INSERT` uniquement sur `audit_logs_auditlog` et `usage_usagerecord`)
- `sikaid_test` (`LOGIN NOSUPERUSER CREATEDB NOCREATEROLE NOINHERIT`, avec `ALTER ROLE sikaid_test SET sikaid.allow_audit_truncate = 'on'`), **uniquement lorsque `SIKAID_PROVISION_TEST_ROLE=true`** (dev/CI uniquement, jamais en staging/production).

## Application sur un volume vierge
Le script `docker/postgres/init/01-provision-roles.sh` est monté dans `/docker-entrypoint-initdb.d/` et s'exécute automatiquement lors de l'initialisation d'un volume PostgreSQL neuf si `SIKAID_MIGRATOR_PASSWORD` et `SIKAID_APP_PASSWORD` sont définis dans `.env`.

## Application sur une base locale déjà initialisée
PostgreSQL ne ré-exécute pas `/docker-entrypoint-initdb.d/` sur un volume déjà initialisé. Exécutez le script idempotent manuellement :

```powershell
# Si les variables SIKAID_* sont déjà renseignées dans .env :
docker compose exec -T db sh /docker-entrypoint-initdb.d/01-provision-roles.sh

# Ou en passant les variables pour cette commande uniquement :
docker compose exec -T `
  -e SIKAID_PROVISION_TEST_ROLE=true `
  -e SIKAID_MIGRATOR_PASSWORD="<migrator-password>" `
  -e SIKAID_APP_PASSWORD="<app-password>" `
  -e SIKAID_TEST_PASSWORD="<test-password>" `
  db sh /docker-entrypoint-initdb.d/01-provision-roles.sh
```

## Exécution de `pytest` sous `sikaid_test` + seconde connexion `sikaid_app`
```powershell
docker compose exec -T `
  -e DJANGO_SETTINGS_MODULE=config.settings.test `
  -e DATABASE_URL="postgres://sikaid_test:<test-password>@db:5432/sikaid" `
  -e TEST_APP_DATABASE_URL="postgres://sikaid_app:<app-password>@db:5432/sikaid" `
  web pytest
```
