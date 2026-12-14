// Senhas (Argon2id), TOTP com proteção contra replay, códigos de recuperação e trilha de auditoria.
import { hash, verify } from '@node-rs/argon2';
import * as OTPAuth from 'otpauth';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { hmac, sha256 } from './crypto.js';

// ---------- Senhas ----------
// OWASP Password Storage Cheat Sheet: Argon2id, m=19 MiB, t=2, p=1 (mínimo recomendado).
export const ARGON2 = { algorithm: 2 /* Argon2id */, memoryCost: 19456, timeCost: 2, parallelism: 1 };
const COMMON = new Set([
  'password', 'password123', '123456789012', 'qwertyuiop12', 'senha123456', 'senhasenha12',
  'administrator', 'letmein12345', 'iloveyou1234', 'welcome12345', 'abcdefghijkl', '111111111111',
  'aaaaaaaaaaaa', '000000000000', 'passwordpassword', 'mudar123mudar',
]);

export const normalizePassword = (p) => p.normalize('NFKC');

/** Retorna lista de problemas (vazia = senha aceita). Segue NIST SP 800-63B: tamanho, sem regras de composição. */
export function passwordProblems(password, email = '') {
  const p = normalizePassword(password);
  const problems = [];
  if ([...p].length < 12) problems.push('A senha deve ter ao menos 12 caracteres');
  if ([...p].length > 128) problems.push('A senha deve ter no máximo 128 caracteres');
  if (COMMON.has(p.toLowerCase())) problems.push('Senha muito comum');
  if (/^(.)\1+$/.test(p)) problems.push('Senha não pode repetir um único caractere');
  const local = email.split('@')[0]?.toLowerCase();
  if (local && local.length >= 4 && p.toLowerCase().includes(local)) problems.push('A senha não pode conter seu e-mail');
  return problems;
}

export const hashPassword = (p) => hash(normalizePassword(p), ARGON2);
export async function verifyPassword(stored, p) {
  try { return await verify(stored, normalizePassword(p)); } catch { return false; }
}
/** Hash gerado com parâmetros antigos → deve ser refeito no próximo login bem-sucedido. */
export function needsRehash(stored) {
  const m = /^\$argon2id\$v=19\$m=(\d+),t=(\d+),p=(\d+)\$/.exec(stored);
  if (!m) return true;
  return Number(m[1]) < ARGON2.memoryCost || Number(m[2]) < ARGON2.timeCost;
}
// Hash fictício: usado quando o e-mail não existe, para igualar o tempo de resposta (anti-enumeração).
let dummy;
export async function dummyVerify(p) {
  dummy ??= await hashPassword(crypto.randomBytes(16).toString('hex'));
  await verifyPassword(dummy, p);
  return false;
}

// ---------- TOTP (RFC 6238) ----------
const PERIOD = 30;
export const newTotpSecret = () => new OTPAuth.Secret({ size: 20 }).base32;

function totpFor(secretB32, label = 'usuario') {
  return new OTPAuth.TOTP({
    issuer: 'CofreDigital', label, algorithm: 'SHA1', digits: 6, period: PERIOD,
    secret: OTPAuth.Secret.fromBase32(secretB32),
  });
}
export const totpUri = (secretB32, email) => totpFor(secretB32, email).toString();
export const currentTotpStep = (now = Date.now()) => Math.floor(now / 1000 / PERIOD);
export const totpNow =(secretB32, timestamp = Date.now()) => totpFor(secretB32).generate({ timestamp });

/**
 * Valida o código e devolve o "passo" de tempo usado, ou null.
 * Rejeita passo <= lastStep → o mesmo código não pode ser reutilizado (anti-replay).
 */
export function checkTotp(secretB32, token, lastStep, now = Date.now()) {
  if (!/^\d{6}$/.test(token)) return null;
  const delta = totpFor(secretB32).validate({ token, timestamp: now, window: 1 });
  if (delta === null) return null;
  const step = Math.floor(now / 1000 / PERIOD) + delta;
  return step > lastStep ? step : null;
}

// ---------- Códigos de recuperação ----------
const B32 = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
export function newRecoveryCodes(n = 10) {
  return Array.from({ length: n }, () => {
    let s = '';
    for (const b of crypto.randomBytes(10)) s += B32[b % B32.length];
    return `${s.slice(0, 5)}-${s.slice(5)}`;
  });
}
// Códigos têm ~49 bits de entropia + rate limit + uso único → SHA-256 é adequado.
export const hashRecoveryCode = (c) => sha256(c.toUpperCase().replace(/[^A-Z0-9]/g, ''));

// ---------- Auditoria encadeada (HMAC) ----------
const FIELDS = ['ts', 'actor_id', 'action', 'target', 'outcome', 'ip', 'request_id', 'details'];
const canonical = (r) => JSON.stringify(FIELDS.map((f) => r[f] ?? null));

/**
 * Âncora externa: último {seq, hash} guardado FORA do banco. Sem ela, apagar as últimas linhas
 * da cadeia passaria despercebido. Em produção, aponte AUDIT_ANCHOR_FILE para outro volume
 * (idealmente só-anexar ou replicado). Sem arquivo (testes), a âncora vive em memória.
 */
export function createAnchor(file) {
  let mem = null;
  if (file && fs.existsSync(file)) mem = JSON.parse(fs.readFileSync(file, 'utf8'));
  return {
    get: () => mem,
    set(seq, hash) {
      mem = { seq, hash };
      if (file) {
        fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
        fs.writeFileSync(`${file}.tmp`, JSON.stringify(mem));
        fs.renameSync(`${file}.tmp`, file);
      }
    },
  };
}

export function audit(db, key, evt, anchor) {
  const last = db.prepare('SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1').get();
  const prev = last?.hash ?? 'GENESIS';
  const row = {
    ts: Date.now(), actor_id: evt.actor ?? null, action: evt.action, target: evt.target ?? null,
    outcome: evt.outcome, ip: evt.ip ?? null, request_id: evt.requestId ?? null,
    details: evt.details ? JSON.stringify(evt.details) : null,
  };
  const h = hmac(key, `${prev}|${canonical(row)}`);
  const { lastInsertRowid } = db.prepare(`INSERT INTO audit_log (ts, actor_id, action, target, outcome, ip, request_id, details, prev_hash, hash)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(row.ts, row.actor_id, row.action, row.target, row.outcome, row.ip, row.request_id, row.details, prev, h);
  anchor?.set(Number(lastInsertRowid), h);
}

/**
 * Recalcula toda a cadeia. Linha alterada, removida no meio ou reordenada quebra o HMAC;
 * remoção das ÚLTIMAS linhas é detectada comparando com a âncora externa.
 */
export function verifyAudit(db, key, anchor) {
  let prev = 'GENESIS'; let count = 0; let lastSeq = 0;
  const bySeq = new Map();
  const a = anchor?.get();
  for (const r of db.prepare('SELECT * FROM audit_log ORDER BY seq').iterate()) {
    if (r.prev_hash !== prev || hmac(key, `${prev}|${canonical(r)}`) !== r.hash) {
      return { ok: false, brokenAt: r.seq, checked: count };
    }
    if (a && r.seq === a.seq) bySeq.set(r.seq, r.hash);
    prev = r.hash; count++; lastSeq = r.seq;
  }
  if (a && (lastSeq < a.seq || bySeq.get(a.seq) !== a.hash)) {
    return { ok: false, reason: 'truncated_or_rolled_back', expectedSeq: a.seq, lastSeq, checked: count };
  }
  return { ok: true, checked: count };
}
