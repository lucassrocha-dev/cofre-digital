// Cadastro, login (senha + MFA), sessões, troca de senha e gestão de MFA.
import { randomUUID } from 'node:crypto';
import { HttpError, EMAIL, PASSWORD, TOTP, UUID, normEmail, WEB_HEADER, serializeSessionCookie } from '../http.js';
import { randomToken, sha256, sealWithKeyring, openWithKeyring } from '../crypto.js';
import {
  passwordProblems, hashPassword, verifyPassword, needsRehash, dummyVerify,
  newTotpSecret, totpUri, checkTotp, newRecoveryCodes, hashRecoveryCode,
} from '../security.js';

const obj = (required, properties) => ({ type: 'object', required, additionalProperties: false, properties });
const INVALID = () => new HttpError(401, 'invalid_credentials', 'E-mail ou senha inválidos');

export default async function authRoutes(app) {
  const { db, config } = app;
  const kr = config.keyring;
  const auth = { onRequest: [app.authenticate] };
  const strict = { rateLimit: { max: config.limits.loginPerMin, timeWindow: '1 minute' } };
  const mfaAad = (userId) => `totp:${userId}`;
  const cookie = app.sessionCookie;
  const setSessionCookie = (reply, value, maxAgeSec) =>
    reply.header('Set-Cookie', serializeSessionCookie(cookie.name, value, maxAgeSec, cookie.secure));
  /** Login da interface web: pede cookie e precisa vir da mesma origem (anti login-CSRF). */
  const wantsCookie = (req) => {
    if (req.headers[WEB_HEADER] !== '1') return false;
    const site = req.headers['sec-fetch-site'];
    if (site !== undefined && site !== 'same-origin') throw new HttpError(403, 'csrf_rejected', 'Requisição recusada');
    return true;
  };
  const getUser = (id) => db.prepare('SELECT * FROM users WHERE id = ?').get(id);

  function createSession(req, userId, epoch) {
    const token = randomToken(32);
    const now = Date.now();
    const id = randomUUID();
    db.prepare(`INSERT INTO sessions (id, token_hash, user_id, created_at, last_seen, expires_at, ip, user_agent, epoch)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(id, sha256(token), userId, now, now, now + config.session.absoluteMs, req.ip,
        String(req.headers['user-agent'] ?? '').slice(0, 200), epoch);
    // Limite de sessões ativas por usuário: as mais antigas são revogadas.
    db.prepare(`UPDATE sessions SET revoked = 1 WHERE user_id = ? AND revoked = 0 AND id NOT IN
      (SELECT id FROM sessions WHERE user_id = ? AND revoked = 0 ORDER BY created_at DESC, rowid DESC LIMIT ?)`)
      .run(userId, userId, config.limits.maxSessionsPerUser);
    return { token, expiresAt: new Date(now + config.session.absoluteMs).toISOString() };
  }

  const isLocked = (userId, ip, now) => {
    const u = db.prepare('SELECT locked_until FROM users WHERE id = ?').get(userId);
    const p = db.prepare('SELECT locked_until FROM login_failures WHERE user_id = ? AND ip = ?').get(userId, ip);
    return u.locked_until > now || (p?.locked_until ?? 0) > now;
  };

  /** Contadores ATÔMICOS (UPDATE ... +1 RETURNING): requisições paralelas não "perdem" falhas. */
  function registerFailure(userId, ip, now) {
    const { lockout } = config;
    const pair = db.prepare(`INSERT INTO login_failures (user_id, ip, failures, updated_at) VALUES (?, ?, 1, ?)
      ON CONFLICT(user_id, ip) DO UPDATE SET failures = failures + 1, updated_at = excluded.updated_at
      RETURNING failures`).get(userId, ip, now);
    let locked = false;
    if (pair.failures >= lockout.threshold) {
      db.prepare('UPDATE login_failures SET failures = 0, locked_until = ? WHERE user_id = ? AND ip = ?').run(now + lockout.durationMs, userId, ip);
      locked = true;
    }
    const acc = db.prepare('UPDATE users SET failed_logins = failed_logins + 1 WHERE id = ? RETURNING failed_logins').get(userId);
    if (acc.failed_logins >= lockout.accountThreshold) {
      db.prepare('UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?').run(now + lockout.durationMs, userId);
      locked = true;
    }
    return locked;
  }

  /** Valida TOTP e consome o passo de tempo atomicamente (anti-replay mesmo sob concorrência). */
  function consumeTotp(user, code, now = Date.now()) {
    const step = checkTotp(openWithKeyring(kr, user.mfa_secret, mfaAad(user.id)), code, user.mfa_last_step, now);
    if (!step) return false;
    return db.prepare('UPDATE users SET mfa_last_step = ? WHERE id = ? AND mfa_last_step < ?').run(step, user.id, step).changes === 1;
  }

  // ---------- cadastro ----------
  app.post('/auth/register', {
    config: { rateLimit: { max: config.limits.registerPerMin, timeWindow: '1 minute' } },
    schema: { body: obj(['email', 'password'], { email: EMAIL, password: PASSWORD }) },
  }, async (req, reply) => {
    const email = normEmail(req.body.email);
    const problems = passwordProblems(req.body.password, email);
    if (problems.length) throw new HttpError(400, 'weak_password', 'Senha não atende à política', problems);
    const pwHash = await hashPassword(req.body.password); // sempre calcula: tempo igual exista ou não o e-mail
    const r = db.prepare('INSERT OR IGNORE INTO users (id, email, password_hash, created_at) VALUES (?, ?, ?, ?)')
      .run(randomUUID(), email, pwHash, Date.now());
    app.audit(req, { action: 'user.register', outcome: r.changes ? 'success' : 'duplicate' });
    // Mesma resposta nos dois casos: impede enumeração de contas.
    return reply.code(202).send({ message: 'Se o cadastro for possível, você já pode entrar com essas credenciais.' });
  });

  // ---------- login ----------
  app.post('/auth/login', {
    config: strict,
    schema: {
      body: obj(['email', 'password'], {
        email: EMAIL, password: PASSWORD, totp: TOTP, recoveryCode: { type: 'string', minLength: 1, maxLength: 32 },
      }),
    },
  }, async (req, reply) => {
    const web = wantsCookie(req);
    const email = normEmail(req.body.email);
    const now = Date.now();
    const before = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!before) {
      await dummyVerify(req.body.password);
      app.audit(req, { action: 'auth.login', outcome: 'unknown_user' });
      throw INVALID();
    }
    if (isLocked(before.id, req.ip, now)) {
      await dummyVerify(req.body.password);
      app.audit(req, { actor: before.id, action: 'auth.login', outcome: 'locked' });
      throw INVALID();
    }
    const pwOk = await verifyPassword(before.password_hash, req.body.password);
    // ---- daqui em diante não há mais `await` até a sessão ser criada (sem janela TOCTOU) ----
    const user = getUser(before.id);
    if (!pwOk) {
      const locked = registerFailure(user.id, req.ip, now);
      app.audit(req, { actor: user.id, action: 'auth.login', outcome: locked ? 'bad_password_locked' : 'bad_password' });
      throw INVALID();
    }
    // Releitura: bloqueio por tentativas paralelas, troca de senha ou de época durante o Argon2 invalidam este login.
    if (isLocked(user.id, req.ip, Date.now()) || user.password_hash !== before.password_hash) {
      app.audit(req, { actor: user.id, action: 'auth.login', outcome: 'race_rejected' });
      throw INVALID();
    }
    if (user.status !== 'active') {
      app.audit(req, { actor: user.id, action: 'auth.login', outcome: 'disabled' });
      throw INVALID();
    }
    if (user.mfa_enabled) {
      const { totp, recoveryCode } = req.body;
      if (!totp && !recoveryCode) {
        app.audit(req, { actor: user.id, action: 'auth.login', outcome: 'mfa_required' });
        throw new HttpError(401, 'mfa_required', 'Informe o código do autenticador');
      }
      const ok = totp
        ? consumeTotp(user, totp, now)
        : db.prepare('UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL')
          .run(now, user.id, hashRecoveryCode(recoveryCode)).changes === 1;
      if (!ok) {
        const locked = registerFailure(user.id, req.ip, now);
        app.audit(req, { actor: user.id, action: 'auth.login', outcome: locked ? 'mfa_invalid_locked' : 'mfa_invalid' });
        throw new HttpError(401, 'mfa_invalid', 'Código inválido');
      }
      if (recoveryCode) app.audit(req, { actor: user.id, action: 'auth.recovery_code_used', outcome: 'success' });
    }
    db.prepare('UPDATE users SET failed_logins = 0 WHERE id = ?').run(user.id);
    db.prepare('DELETE FROM login_failures WHERE user_id = ? AND ip = ?').run(user.id, req.ip);
    const s = createSession(req, user.id, user.session_epoch);
    app.audit(req, { actor: user.id, action: 'auth.login', outcome: 'success' });
    if (web) setSessionCookie(reply, s.token, Math.floor(config.session.absoluteMs / 1000));
    if (needsRehash(user.password_hash)) {
      // Condicional: não sobrescreve uma troca de senha concorrente.
      const fresh = await hashPassword(req.body.password);
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ?').run(fresh, user.id, user.password_hash);
    }
    // Na web o token fica só no cookie HttpOnly: nunca chega ao JavaScript da página.
    return web ? { expiresAt: s.expiresAt } : s;
  });

  app.post('/auth/logout', auth, async (req, reply) => {
    db.prepare('UPDATE sessions SET revoked = 1 WHERE id = ?').run(req.session.id);
    app.audit(req, { actor: req.user.id, action: 'auth.logout', outcome: 'success' });
    if (req.session.viaCookie) setSessionCookie(reply, '', 0);
    return reply.code(204).send();
  });

  app.get('/me', auth, async (req) => {
    const u = getUser(req.user.id);
    return { id: u.id, email: u.email, role: u.role, mfaEnabled: Boolean(u.mfa_enabled), createdAt: new Date(u.created_at).toISOString() };
  });

  // ---------- sessões ----------
  app.get('/auth/sessions', auth, async (req) => {
    const rows = db.prepare(`SELECT s.id, s.created_at, s.last_seen, s.ip, s.user_agent FROM sessions s JOIN users u ON u.id = s.user_id
      WHERE s.user_id = ? AND s.revoked = 0 AND s.expires_at > ? AND s.epoch = u.session_epoch ORDER BY s.last_seen DESC`).all(req.user.id, Date.now());
    return rows.map((r) => ({ id: r.id, current: r.id === req.session.id, createdAt: new Date(r.created_at).toISOString(),
      lastSeen: new Date(r.last_seen).toISOString(), ip: r.ip, userAgent: r.user_agent }));
  });
  app.delete('/auth/sessions/:id', { ...auth, schema: { params: { type: 'object', required: ['id'], additionalProperties: false, properties: { id: UUID } } } }, async (req, reply) => {
    const r = db.prepare('UPDATE sessions SET revoked = 1 WHERE id = ? AND user_id = ? AND revoked = 0').run(req.params.id, req.user.id);
    if (r.changes !== 1) throw new HttpError(404, 'not_found', 'Não encontrado');
    app.audit(req, { actor: req.user.id, action: 'auth.session_revoke', target: req.params.id, outcome: 'success' });
    return reply.code(204).send();
  });

  // ---------- senha (reautenticação: senha atual + TOTP se MFA ativo) ----------
  app.post('/auth/password', {
    ...auth, config: strict,
    schema: { body: obj(['currentPassword', 'newPassword'], { currentPassword: PASSWORD, newPassword: PASSWORD, totp: TOTP }) },
  }, async (req, reply) => {
    const before = getUser(req.user.id);
    const pwOk = await verifyPassword(before.password_hash, req.body.currentPassword);
    const user = getUser(req.user.id);
    const mfaOk = pwOk && (!user.mfa_enabled || Boolean(req.body.totp && consumeTotp(user, req.body.totp)));
    if (!pwOk || !mfaOk || user.password_hash !== before.password_hash) {
      registerFailure(user.id, req.ip, Date.now());
      app.audit(req, { actor: user.id, action: 'auth.password_change', outcome: 'reauth_failed' });
      throw new HttpError(403, 'reauth_failed', user.mfa_enabled ? 'Senha atual ou código inválidos' : 'Senha atual incorreta');
    }
    const problems = passwordProblems(req.body.newPassword, req.user.email);
    if (problems.length) throw new HttpError(400, 'weak_password', 'Senha não atende à política', problems);
    const newHash = await hashPassword(req.body.newPassword);
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(newHash, user.id);
    app.bumpSessionEpoch(user.id, req.session.id);
    app.audit(req, { actor: user.id, action: 'auth.password_change', outcome: 'success' });
    return reply.code(204).send();
  });

  // ---------- MFA ----------
  app.post('/auth/mfa/setup', {
    ...auth, config: strict, schema: { body: obj(['password'], { password: PASSWORD }) },
  }, async (req) => {
    const u = getUser(req.user.id);
    if (u.mfa_enabled) throw new HttpError(409, 'mfa_already_enabled', 'MFA já está ativo');
    if (!(await verifyPassword(u.password_hash, req.body.password))) {
      registerFailure(u.id, req.ip, Date.now());
      throw new HttpError(403, 'reauth_failed', 'Senha incorreta');
    }
    const secret = newTotpSecret();
    db.prepare('UPDATE users SET mfa_pending = ? WHERE id = ? AND mfa_enabled = 0').run(sealWithKeyring(kr, secret, mfaAad(u.id)), u.id);
    app.audit(req, { actor: u.id, action: 'auth.mfa_setup', outcome: 'success' });
    return { secret, otpauthUri: totpUri(secret, req.user.email) };
  });

  app.post('/auth/mfa/enable', {
    ...auth, config: strict, schema: { body: obj(['totp'], { totp: TOTP }) },
  }, async (req) => {
    const u = getUser(req.user.id);
    if (u.mfa_enabled || !u.mfa_pending) throw new HttpError(409, 'mfa_not_pending', 'Execute o setup de MFA primeiro');
    const secret = openWithKeyring(kr, u.mfa_pending, mfaAad(u.id));
    const step = checkTotp(secret, req.body.totp, u.mfa_last_step);
    if (!step) {
      registerFailure(u.id, req.ip, Date.now());
      app.audit(req, { actor: u.id, action: 'auth.mfa_enable', outcome: 'mfa_invalid' });
      throw new HttpError(400, 'mfa_invalid', 'Código inválido');
    }
    const codes = newRecoveryCodes();
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('UPDATE users SET mfa_secret = mfa_pending, mfa_pending = NULL, mfa_enabled = 1, mfa_last_step = ? WHERE id = ?').run(step, u.id);
      db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(u.id);
      const ins = db.prepare('INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)');
      for (const c of codes) ins.run(u.id, hashRecoveryCode(c));
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    app.bumpSessionEpoch(u.id, req.session.id); // sessões abertas só com senha deixam de valer
    app.audit(req, { actor: u.id, action: 'auth.mfa_enable', outcome: 'success' });
    return { recoveryCodes: codes };
  });

  app.post('/auth/mfa/disable', {
    ...auth, config: strict, schema: { body: obj(['password', 'totp'], { password: PASSWORD, totp: TOTP }) },
  }, async (req, reply) => {
    const before = getUser(req.user.id);
    if (!before.mfa_enabled) throw new HttpError(409, 'mfa_not_enabled', 'MFA não está ativo');
    const pwOk = await verifyPassword(before.password_hash, req.body.password);
    const u = getUser(req.user.id);
    const totpOk = pwOk && u.mfa_enabled && consumeTotp(u, req.body.totp);
    if (!pwOk || !totpOk) {
      registerFailure(u.id, req.ip, Date.now());
      app.audit(req, { actor: u.id, action: 'auth.mfa_disable', outcome: 'reauth_failed' });
      throw new HttpError(403, 'reauth_failed', 'Senha ou código inválidos');
    }
    db.prepare('UPDATE users SET mfa_enabled = 0, mfa_secret = NULL, mfa_pending = NULL WHERE id = ?').run(u.id);
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(u.id);
    app.bumpSessionEpoch(u.id, req.session.id);
    app.audit(req, { actor: u.id, action: 'auth.mfa_disable', outcome: 'success' });
    return reply.code(204).send();
  });
}
