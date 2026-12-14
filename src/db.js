// Banco SQLite + executor de migrations versionadas com checksum e rollback.
import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { sha256 } from './crypto.js';

export const MIGRATIONS_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'migrations');

export function openDb(file) {
  if (file !== ':memory:') fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec('PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;');
  if (file !== ':memory:') db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;');
  return db;
}

function listMigrations(dir = MIGRATIONS_DIR) {
  return fs.readdirSync(dir)
    .filter((f) => /^\d{3}_[a-z0-9_]+\.up\.sql$/.test(f))
    .sort()
    .map((f) => {
      const version = f.split('_')[0];
      const name = f.replace(/\.up\.sql$/, '');
      const up = fs.readFileSync(path.join(dir, f), 'utf8');
      const downFile = path.join(dir, `${name}.down.sql`);
      return { version, name, up, down: fs.existsSync(downFile) ? fs.readFileSync(downFile, 'utf8') : null, checksum: sha256(up) };
    });
}

function ensureTable(db) {
  db.exec(`CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY, name TEXT NOT NULL, checksum TEXT NOT NULL, applied_at INTEGER NOT NULL)`);
}

function tx(db, fn) {
  db.exec('BEGIN IMMEDIATE');
  try { fn(); db.exec('COMMIT'); } catch (e) { db.exec('ROLLBACK'); throw e; }
}

export function migrationStatus(db, dir) {
  ensureTable(db);
  const applied = new Map(db.prepare('SELECT version, checksum FROM schema_migrations').all().map((r) => [r.version, r.checksum]));
  return listMigrations(dir).map((m) => ({
    version: m.version, name: m.name, applied: applied.has(m.version),
    drift: applied.has(m.version) && applied.get(m.version) !== m.checksum,
  }));
}

/** Aplica pendentes. Falha se uma migration já aplicada foi editada (drift de checksum). */
export function migrateUp(db, dir) {
  ensureTable(db);
  const applied = new Map(db.prepare('SELECT version, checksum FROM schema_migrations').all().map((r) => [r.version, r.checksum]));
  const done = [];
  for (const m of listMigrations(dir)) {
    if (applied.has(m.version)) {
      if (applied.get(m.version) !== m.checksum) throw new Error(`Migration ${m.name} foi alterada após aplicada`);
      continue;
    }
    tx(db, () => {
      db.exec(m.up);
      db.prepare('INSERT INTO schema_migrations (version, name, checksum, applied_at) VALUES (?, ?, ?, ?)')
        .run(m.version, m.name, m.checksum, Date.now());
    });
    done.push(m.name);
  }
  const fk = db.prepare('PRAGMA foreign_key_check').all();
  if (fk.length) throw new Error('Violação de integridade referencial após migration');
  return done;
}

/** Reverte as `steps` últimas migrations. Migration sem .down.sql é irreversível e bloqueia. */
export function migrateDown(db, steps = 1, dir) {
  ensureTable(db);
  const all = new Map(listMigrations(dir).map((m) => [m.version, m]));
  const applied = db.prepare('SELECT version FROM schema_migrations ORDER BY version DESC LIMIT ?').all(steps);
  const done = [];
  for (const { version } of applied) {
    const m = all.get(version);
    if (!m?.down) throw new Error(`Migration ${version} não é reversível`);
    tx(db, () => {
      db.exec(m.down);
      db.prepare('DELETE FROM schema_migrations WHERE version = ?').run(version);
    });
    done.push(m.name);
  }
  return done;
}
