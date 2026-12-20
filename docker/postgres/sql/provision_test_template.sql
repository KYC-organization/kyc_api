-- Applied to template1 ONLY when SIKAID_PROVISION_TEST_ROLE=true (dev/CI).
-- Ensures ephemeral test databases created by sikaid_test (e.g. test_sikaid)
-- inherit least-privilege public schema grants and default table privileges for sikaid_app.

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
