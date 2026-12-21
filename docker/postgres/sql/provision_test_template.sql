-- Appliqué à template1 UNIQUEMENT lorsque SIKAID_PROVISION_TEST_ROLE=true (dev/CI).
-- Garantit que les bases de test éphémères créées par sikaid_test (ex. test_sikaid)
-- héritent des droits minimaux sur le schéma public et par défaut pour sikaid_app.

REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO sikaid_app;
GRANT USAGE, CREATE ON SCHEMA public TO sikaid_migrator;
GRANT USAGE, CREATE ON SCHEMA public TO sikaid_test;

ALTER DEFAULT PRIVILEGES FOR ROLE sikaid_migrator IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sikaid_app;
ALTER DEFAULT PRIVILEGES FOR ROLE sikaid_migrator IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO sikaid_app;

ALTER DEFAULT PRIVILEGES FOR ROLE sikaid_test IN SCHEMA public
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO sikaid_app;
ALTER DEFAULT PRIVILEGES FOR ROLE sikaid_test IN SCHEMA public
    GRANT USAGE, SELECT ON SEQUENCES TO sikaid_app;
