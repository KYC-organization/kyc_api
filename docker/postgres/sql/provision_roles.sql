-- Provisionnement idempotent des rôles et privilèges PostgreSQL 16 pour SikaID.
-- Attend les variables psql : db_name, migrator_password, app_password,
-- provision_test_role ('true'|'false') et test_password (si activé).

-- Redirige les retours de set_config vers /dev/null pour ne jamais afficher les mots de passe.
\o /dev/null
SELECT set_config('sikaid_init.db_name', :'db_name', false);
SELECT set_config('sikaid_init.migrator_password', :'migrator_password', false);
SELECT set_config('sikaid_init.app_password', :'app_password', false);
SELECT set_config('sikaid_init.provision_test_role', :'provision_test_role', false);
SELECT set_config('sikaid_init.test_password', :'test_password', false);
\o

DO $$
DECLARE
    v_db_name text := current_setting('sikaid_init.db_name');
    v_migrator_pw text := current_setting('sikaid_init.migrator_password');
    v_app_pw text := current_setting('sikaid_init.app_password');
    v_provision_test boolean := current_setting('sikaid_init.provision_test_role') = 'true';
    v_test_pw text := current_setting('sikaid_init.test_password');
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sikaid_migrator') THEN
        EXECUTE format(
            'CREATE ROLE sikaid_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
            v_migrator_pw
        );
    ELSE
        EXECUTE format(
            'ALTER ROLE sikaid_migrator WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
            v_migrator_pw
        );
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sikaid_app') THEN
        EXECUTE format(
            'CREATE ROLE sikaid_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
            v_app_pw
        );
    ELSE
        EXECUTE format(
            'ALTER ROLE sikaid_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
            v_app_pw
        );
    END IF;

    -- Garantit que sikaid_app et sikaid_migrator ne portent jamais le contournement truncate.
    ALTER ROLE sikaid_app RESET sikaid.allow_audit_truncate;
    ALTER ROLE sikaid_migrator RESET sikaid.allow_audit_truncate;

    IF v_provision_test THEN
        IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sikaid_test') THEN
            EXECUTE format(
                'CREATE ROLE sikaid_test LOGIN NOSUPERUSER CREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
                v_test_pw
            );
        ELSE
            EXECUTE format(
                'ALTER ROLE sikaid_test WITH LOGIN NOSUPERUSER CREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
                v_test_pw
            );
        END IF;

        -- Autorise TRUNCATE lors du flush Django uniquement pour le rôle de test dev/CI.
        ALTER ROLE sikaid_test SET sikaid.allow_audit_truncate = 'on';
    END IF;

    -- Verrouille les droits par défaut sur la base de données et le schéma public.
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', v_db_name);
    REVOKE ALL ON SCHEMA public FROM PUBLIC;

    EXECUTE format('GRANT CONNECT, TEMP ON DATABASE %I TO sikaid_migrator', v_db_name);
    EXECUTE format('GRANT CONNECT, TEMP ON DATABASE %I TO sikaid_app', v_db_name);
    GRANT USAGE, CREATE ON SCHEMA public TO sikaid_migrator;
    GRANT USAGE ON SCHEMA public TO sikaid_app;

    ALTER DEFAULT PRIVILEGES FOR ROLE sikaid_migrator IN SCHEMA public
        GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sikaid_app;
    ALTER DEFAULT PRIVILEGES FOR ROLE sikaid_migrator IN SCHEMA public
        GRANT USAGE, SELECT ON SEQUENCES TO sikaid_app;

    IF v_provision_test THEN
        EXECUTE format('GRANT CONNECT, TEMP ON DATABASE %I TO sikaid_test', v_db_name);
        GRANT USAGE, CREATE ON SCHEMA public TO sikaid_test;
        ALTER DEFAULT PRIVILEGES FOR ROLE sikaid_test IN SCHEMA public
            GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sikaid_app;
        ALTER DEFAULT PRIVILEGES FOR ROLE sikaid_test IN SCHEMA public
            GRANT USAGE, SELECT ON SEQUENCES TO sikaid_app;
    END IF;

    -- Accorde l'accès runtime aux tables/séquences existantes puis reverrouille les sensibles.
    GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO sikaid_app;
    GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO sikaid_app;

    IF to_regclass('public.django_migrations') IS NOT NULL THEN
        REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE django_migrations FROM PUBLIC;
        REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE django_migrations FROM sikaid_app;
        GRANT SELECT ON TABLE django_migrations TO sikaid_app;
    END IF;

    IF to_regclass('public.audit_logs_auditlog') IS NOT NULL THEN
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE audit_logs_auditlog FROM PUBLIC;
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE audit_logs_auditlog FROM sikaid_app;
        GRANT SELECT, INSERT ON TABLE audit_logs_auditlog TO sikaid_app;
    END IF;

    IF to_regclass('public.usage_usagerecord') IS NOT NULL THEN
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE usage_usagerecord FROM PUBLIC;
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE usage_usagerecord FROM sikaid_app;
        GRANT SELECT, INSERT ON TABLE usage_usagerecord TO sikaid_app;
    END IF;

    IF to_regclass('public.billing_invoice') IS NOT NULL THEN
        REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE billing_invoice FROM PUBLIC;
        REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE billing_invoice FROM sikaid_app;
        GRANT SELECT, INSERT, UPDATE ON TABLE billing_invoice TO sikaid_app;
    END IF;

    IF to_regclass('public.billing_invoiceline') IS NOT NULL THEN
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE billing_invoiceline FROM PUBLIC;
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE billing_invoiceline FROM sikaid_app;
        GRANT SELECT, INSERT ON TABLE billing_invoiceline TO sikaid_app;
    END IF;

    IF to_regclass('public.billing_paymentrecord') IS NOT NULL THEN
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE billing_paymentrecord FROM PUBLIC;
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE billing_paymentrecord FROM sikaid_app;
        GRANT SELECT, INSERT ON TABLE billing_paymentrecord TO sikaid_app;
    END IF;

    IF to_regclass('public.internal_admin_internalsupportnote') IS NOT NULL THEN
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE internal_admin_internalsupportnote FROM PUBLIC;
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE internal_admin_internalsupportnote FROM sikaid_app;
        GRANT SELECT, INSERT ON TABLE internal_admin_internalsupportnote TO sikaid_app;
    END IF;
END;
$$;

RESET sikaid_init.db_name;
RESET sikaid_init.migrator_password;
RESET sikaid_init.app_password;
RESET sikaid_init.provision_test_role;
RESET sikaid_init.test_password;
