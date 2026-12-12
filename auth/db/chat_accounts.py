"""DDL shared by the legacy create_all path and the chat identity migration.

Rename before create_all: otherwise an existing installation could acquire a
second, empty identity table and silently lose access to its legacy mappings.
"""

CHAT_ACCOUNT_RENAME_SQL = """
DO $$
DECLARE
    legacy_kind "char";
BEGIN
    SELECT relkind INTO legacy_kind FROM pg_class
        WHERE oid = to_regclass('tinode_links');
    IF legacy_kind IN ('r', 'p') THEN
        IF to_regclass('chat_account_links') IS NOT NULL THEN
            RAISE EXCEPTION
                'Both physical chat identity tables exist; reconcile before upgrade';
        END IF;
        ALTER TABLE tinode_links RENAME TO chat_account_links;
    ELSIF legacy_kind IS NOT NULL AND legacy_kind <> 'v' THEN
        RAISE EXCEPTION 'Unsupported legacy chat identity relation';
    END IF;
END $$;
"""

CHAT_ACCOUNT_VIEW_SQL = (
    "CREATE OR REPLACE VIEW tinode_links AS SELECT * FROM chat_account_links"
)
