DROP INDEX IF EXISTS idx_sessions_expires;
DROP TABLE IF EXISTS login_failures;
ALTER TABLE sessions DROP COLUMN epoch;
ALTER TABLE users DROP COLUMN session_epoch;
