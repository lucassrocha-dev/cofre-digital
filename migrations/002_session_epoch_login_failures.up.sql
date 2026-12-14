-- Corrige achados da revisão adversarial:
--  * session_epoch: invalida sessões criadas em corrida com troca de senha / MFA / desativação.
--  * login_failures: bloqueio por par (conta, IP), com contador atômico.
ALTER TABLE users ADD COLUMN session_epoch INTEGER NOT NULL DEFAULT 0;
ALTER TABLE sessions ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0;
CREATE TABLE login_failures (
  user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  ip           TEXT NOT NULL,
  failures     INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  updated_at   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, ip)
);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);
