// Cadastro, login (senha + MFA), sessões, troca de senha e gestão de MFA.
import { randomUUID } from 'node:crypto';
import { HttpError, EMAIL, PASSWORD, TOTP, UUID, normEmail } from '../http.js';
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
  const mfaAad = (userId) => `totp:${userId}`;

  function createSession(req, userId) {
    const token = randomToken(32);
    const now = Date.now();
    const id = randomUUID();
    db.prepare(`INSERT INTO sessions (id, token_hash, user_id, created_at, last_seen, expires_at, ip, user_agent)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(id, sha256(token), userId, now, now, now + config.session.absoluteMs, req.ip,
        String(req.headers['user-agent'] ?? '').slice(0, 200));
    return { token, expiresAt: new Date(now + config.session.absoluteMs).toISOString() };
  }

  const revokeOthers = (userId, keepId) =>
    db.prepare('UPDATE sessions SET revoked = 1 WHERE user_id = ? AND id IS NOT ?').run(userId, keepId ?? null);

  function registerFailure(user, now) {
    const failed = user.failed_logins + 1;
    if (failed >= config.lockout.threshold) {
      db.prepare('UPDATE users SET failed_logins = 0, locked_until = ? WHERE id = ?').run(now + config.lockout.durationMs, user.id);
      return true;
    }
    db.prepare('UPDATE users SET failed_logins = ? WHERE id = ?').run(failed, user.id);
    return false;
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
    const exists = db.prepare('SELECT 1 FROM users WHERE email = ?').get(email);
    if (!exists) {
      const id = randomUUID();
      db.prepare('INSERT INTO users (id, email, password_hash, created_at) VALUES (?, ?, ?, ?)').run(id, email, pwHash, Date.now());
      app.audit(req, { actor: id, action: 'user.register', outcome: 'success' });
    } else {
      app.audit(req, { action: 'user.register', outcome: 'duplicate' });
    }
    // Mesma resposta nos dois casos: impede enumeração de contas.
    return reply.code(202).send({ message: 'Se o cadastro for possível, você já pode entrar com essas credenciais.' });
  });

  // ---------- login ----------
  app.post('/auth/login', {
    config: { rateLimit: { max: config.limits.loginPerMin, timeWindow: '1 minute' } },
    schema: {
      body: obj(['email', 'password'], {
        email: EMAIL, password: PASSWORD, totp: TOTP, recoveryCode: { type: 'string', maxLength: 32 },
      }),
    },
  }, async (req) => {
    const email = normEmail(req.body.email);
    const now = Date.now();
    const user = db.prepare('SELECT * FROM users WHERE email = ?').get(email);
    if (!user) {
      await dummyVerify(req.body.password);
      app.audit(req, { action: 'auth.login', outcome: 'unknown_user' });
      throw INVALID();
    }
    if (user.locked_until > now) {
      await dummyVerify(req.body.password);
      app.audit(req, { actor: user.id, action: 'auth.login', outcome: 'locked' });
      throw INVALID();
    }
    if (!(await verifyPassword(user.password_hash, req.body.password))) {
      const locked = registerFailure(user, now);
      app.audit(req, { actor: user.id, action: 'auth.login', outcome: locked ? 'bad_password_locked' : 'bad_password' });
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
      let ok = false;
      if (totp) {
        const secret = openWithKeyring(kr, user.mfa_secret, mfaAad(user.id));
        const step = checkTotp(secret, totp, user.mfa_last_step, now);
        if (step) {
          // UPDATE condicional: duas requisições simultâneas com o mesmo código → só uma vence.
          ok = db.prepare('UPDATE users SET mfa_last_step = ? WHERE id = ? AND mfa_last_step < ?').run(step, user.id, step).changes === 1;
        }
      } else {
        ok = db.prepare('UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL')
          .run(now, user.id, hashRecoveryCode(recoveryCode)).changes === 1;
      }
      if (!ok) {
        const locked = registerFailure(user, now);
        app.audit(req, { actor: user.id, action: 'auth.login', outcome: locked ? 'mfa_invalid_locked' : 'mfa_invalid' });
        throw new HttpError(401, 'mfa_invalid', 'Código inválido');
      }
      if (recoveryCode) app.audit(req, { actor: user.id, action: 'auth.recovery_code_used', outcome: 'success' });
    }
    db.prepare('UPDATE users SET failed_logins = 0, locked_until = 0 WHERE id = ?').run(user.id);
    if (needsRehash(user.password_hash)) {
      db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(await hashPassword(req.body.password), user.id);
    }
    const s = createSession(req, user.id);
    app.audit(req, { actor: user.id, action: 'auth.login', outcome: 'success' });
    return s;
  });

  app.post('/auth/logout', auth, async (req, reply) => {
    db.prepare('UPDATE sessions SET revoked = 1 WHERE id = ?').run(req.session.id);
    app.audit(req, { actor: req.user.id, action: 'auth.logout', outcome: 'success' });
    return reply.code(204).send();
  });

  app.get('/me', auth, async (req) => {
    const u = db.prepare('SELECT id, email, role, mfa_enabled, created_at FROM users WHERE id = ?').get(req.user.id);
    return { id: u.id, email: u.email, role: u.role, mfaEnabled: Boolean(u.mfa_enabled), createdAt: new Date(u.created_at).toISOString() };
  });

  // ---------- sessões ----------
  app.get('/auth/sessions', auth, async (req) => {
    const rows = db.prepare(`SELECT id, created_at, last_seen, ip, user_agent FROM sessions
      WHERE user_id = ? AND revoked = 0 AND expires_at > ? ORDER BY last_seen DESC`).all(req.user.id, Date.now());
    return rows.map((r) => ({ id: r.id, current: r.id === req.session.id, createdAt: new Date(r.created_at).toISOString(),
      lastSeen: new Date(r.last_seen).toISOString(), ip: r.ip, userAgent: r.user_agent }));
  });
  app.delete('/auth/sessions/:id', { ...auth, schema: { params: { type: 'object', required: ['id'], additionalProperties: false, properties: { id: UUID } } } }, async (req, reply) => {
    const r = db.prepare('UPDATE sessions SET revoked = 1 WHERE id = ? AND user_id = ?').run(req.params.id, req.user.id);
    if (r.changes !== 1) throw new HttpError(404, 'not_found', 'Não encontrado');
    app.audit(req, { actor: req.user.id, action: 'auth.session_revoke', target: req.params.id, outcome: 'success' });
    return reply.code(204).send();
  });

  // ---------- senha (reautenticação obrigatória) ----------
  app.post('/auth/password', {
    ...auth, config: { rateLimit: { max: config.limits.loginPerMin, timeWindow: '1 minute' } },
    schema: { body: obj(['currentPassword', 'newPassword'], { currentPassword: PASSWORD, newPassword: PASSWORD }) },
  }, async (req, reply) => {
    const u = db.prepare('SELECT password_hash FROM users WHERE id = ?').get(req.user.id);
    if (!(await verifyPassword(u.password_hash, req.body.currentPassword))) {
      app.audit(req, { actor: req.user.id, action: 'auth.password_change', outcome: 'bad_password' });
      throw new HttpError(403, 'reauth_failed', 'Senha atual incorreta');
    }
    const problems = passwordProblems(req.body.newPassword, req.user.email);
    if (problems.length) throw new HttpError(400, 'weak_password', 'Senha não atende à política', problems);
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(await hashPassword(req.body.newPassword), req.user.id);
    revokeOthers(req.user.id, req.session.id);
    app.audit(req, { actor: req.user.id, action: 'auth.password_change', outcome: 'success' });
    return reply.code(204).send();
  });

  // ---------- MFA ----------
  app.post('/auth/mfa/setup', {
    ...auth, config: { rateLimit: { max: config.limits.loginPerMin, timeWindow: '1 minute' } },
    schema: { body: obj(['password'], { password: PASSWORD }) },
  }, async (req) => {
    const u = db.prepare('SELECT password_hash, mfa_enabled FROM users WHERE id = ?').get(req.user.id);
    if (u.mfa_enabled) throw new HttpError(409, 'mfa_already_enabled', 'MFA já está ativo');
    if (!(await verifyPassword(u.password_hash, req.body.password))) throw new HttpError(403, 'reauth_failed', 'Senha incorreta');
    const secret = newTotpSecret();
    db.prepare('UPDATE users SET mfa_pending = ? WHERE id = ?').run(sealWithKeyring(kr, secret, mfaAad(req.user.id)), req.user.id);
    app.audit(req, { actor: req.user.id, action: 'auth.mfa_setup', outcome: 'success' });
    return { secret, otpauthUri: totpUri(secret, req.user.email) };
  });

  app.post('/auth/mfa/enable', {
    ...auth, config: { rateLimit: { max: config.limits.loginPerMin, timeWindow: '1 minute' } },
    schema: { body: obj(['totp'], { totp: TOTP }) },
  }, async (req) => {
    const u = db.prepare('SELECT mfa_pending, mfa_enabled FROM users WHERE id = ?').get(req.user.id);
    if (u.mfa_enabled || !u.mfa_pending) throw new HttpError(409, 'mfa_not_pending', 'Execute o setup de MFA primeiro');
    const secret = openWithKeyring(kr, u.mfa_pending, mfaAad(req.user.id));
    const step = checkTotp(secret, req.body.totp, 0);
    if (!step) {
      app.audit(req, { actor: req.user.id, action: 'auth.mfa_enable', outcome: 'mfa_invalid' });
      throw new HttpError(400, 'mfa_invalid', 'Código inválido');
    }
    const codes = newRecoveryCodes();
    db.exec('BEGIN IMMEDIATE');
    try {
      db.prepare('UPDATE users SET mfa_secret = mfa_pending, mfa_pending = NULL, mfa_enabled = 1, mfa_last_step = ? WHERE id = ?').run(step, req.user.id);
      db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(req.user.id);
      const ins = db.prepare('INSERT INTO recovery_codes (user_id, code_hash) VALUES (?, ?)');
      for (const c of codes) ins.run(req.user.id, hashRecoveryCode(c));
      db.exec('COMMIT');
    } catch (e) { db.exec('ROLLBACK'); throw e; }
    revokeOthers(req.user.id, req.session.id);
    app.audit(req, { actor: req.user.id, action: 'auth.mfa_enable', outcome: 'success' });
    return { recoveryCodes: codes };
  });

  app.post('/auth/mfa/disable', {
    ...auth, config: { rateLimit: { max: config.limits.loginPerMin, timeWindow: '1 minute' } },
    schema: { body: obj(['password', 'totp'], { password: PASSWORD, totp: TOTP }) },
  }, async (req, reply) => {
    const u = db.prepare('SELECT password_hash, mfa_enabled, mfa_secret, mfa_last_step FROM users WHERE id = ?').get(req.user.id);
    if (!u.mfa_enabled) throw new HttpError(409, 'mfa_not_enabled', 'MFA não está ativo');
    const pwOk = await verifyPassword(u.password_hash, req.body.password);
    const step = checkTotp(openWithKeyring(kr, u.mfa_secret, mfaAad(req.user.id)), req.body.totp, u.mfa_last_step);
    if (!pwOk || !step) {
      app.audit(req, { actor: req.user.id, action: 'auth.mfa_disable', outcome: 'reauth_failed' });
      throw new HttpError(403, 'reauth_failed', 'Senha ou código inválidos');
    }
    db.prepare('UPDATE users SET mfa_enabled = 0, mfa_secret = NULL, mfa_pending = NULL, mfa_last_step = ? WHERE id = ?').run(step, req.user.id);
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(req.user.id);
    app.audit(req, { actor: req.user.id, action: 'auth.mfa_disable', outcome: 'success' });
    return reply.code(204).send();
  });
}
