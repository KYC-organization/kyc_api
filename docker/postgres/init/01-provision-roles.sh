#!/bin/sh
set -eu

# Provisionne les rôles PostgreSQL dédiés (sikaid_migrator, sikaid_app et en option sikaid_test).
# Les mots de passe doivent provenir des variables d'environnement et ne jamais être codés en dur.

DB_NAME="${POSTGRES_DB:-sikaid}"
ADMIN_USER="${POSTGRES_USER:-sikaid}"
PROVISION_TEST="${SIKAID_PROVISION_TEST_ROLE:-false}"
SQL_DIR="/opt/sikaid/sql"

if [ -z "${SIKAID_MIGRATOR_PASSWORD:-}" ] || [ -z "${SIKAID_APP_PASSWORD:-}" ]; then
    echo "Skipping role provisioning: set SIKAID_MIGRATOR_PASSWORD and SIKAID_APP_PASSWORD." >&2
    exit 0
fi

if [ "$PROVISION_TEST" = "true" ] && [ -z "${SIKAID_TEST_PASSWORD:-}" ]; then
    echo "Error: SIKAID_TEST_PASSWORD is required when SIKAID_PROVISION_TEST_ROLE=true." >&2
    exit 1
fi

psql -q -v ON_ERROR_STOP=1 \
    --username "$ADMIN_USER" \
    --dbname "$DB_NAME" \
    -v db_name="$DB_NAME" \
    -v migrator_password="$SIKAID_MIGRATOR_PASSWORD" \
    -v app_password="$SIKAID_APP_PASSWORD" \
    -v provision_test_role="$PROVISION_TEST" \
    -v test_password="${SIKAID_TEST_PASSWORD:-}" \
    -f "$SQL_DIR/provision_roles.sql"

if [ "$PROVISION_TEST" = "true" ]; then
    psql -q -v ON_ERROR_STOP=1 \
        --username "$ADMIN_USER" \
        --dbname "template1" \
        -f "$SQL_DIR/provision_test_template.sql"
fi
