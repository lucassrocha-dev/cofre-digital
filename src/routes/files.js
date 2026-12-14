// Upload, listagem, download, exclusão e compartilhamento de arquivos cifrados.
import { randomUUID } from 'node:crypto';
import { HttpError, EMAIL, idParams, UUID, normEmail } from '../http.js';
import { envelopeEncrypt, envelopeDecrypt, sha256 } from '../crypto.js';

const NOT_FOUND = () => new HttpError(404, 'not_found', 'Não encontrado');

const PNG_SIG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_IEND = Buffer.from([0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
// Marcação ativa em QUALQUER posição do texto (não só no início) e UTF-7 ("+ADw-" = "<").
const ACTIVE_MARKUP = /<\s*(?:!doctype|script|html|svg|iframe|frame|object|embed|meta|img|body|link|style|form|input|base|math|video|audio|\?xml)\b|<\s*a\s|\+ADw-/i;

/**
 * Tipo real pelo conteúdo. Allowlist com checagem de início E fim da estrutura
 * (PDF termina em %%EOF, PNG em IEND, JPEG em FFD9). Polyglots continuam possíveis:
 * por isso o download é SEMPRE attachment + nosniff + CSP sandbox (defesa em profundidade).
 */
export function detectMime(buf) {
  if (buf.subarray(0, 5).toString('latin1') === '%PDF-') {
    return buf.subarray(-1024).toString('latin1').includes('%%EOF') ? 'application/pdf' : null;
  }
  if (buf.subarray(0, 8).equals(PNG_SIG)) return buf.subarray(-12).equals(PNG_IEND) ? 'image/png' : null;
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return buf.length >= 4 && buf[buf.length - 2] === 0xff && buf[buf.length - 1] === 0xd9 ? 'image/jpeg' : null;
  }
  if (!buf.includes(0)) {
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(buf);
      return ACTIVE_MARKUP.test(text) ? null : 'text/plain';
    } catch { return null; }
  }
  return null;
}

/** O nome é só metadado (nunca vira caminho no disco); mesmo assim é normalizado e limpo. */
export function sanitizeName(raw) {
  let name;
  try { name = decodeURIComponent(String(raw ?? '')); } catch { return null; }
  name = name.normalize('NFC')
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, '') // controle + bidi
    .replace(/[\\/]/g, '_')
    .replace(/^\.+/, '')
    .trim();
  if (!name || [...name].length > 200) return null;
  return name;
}

const toDto = (r, userId) => ({
  id: r.id, name: r.name, mime: r.mime, size: r.size, sha256: r.sha256,
  owned: r.owner_id === userId, createdAt: new Date(r.created_at).toISOString(),
});

export default async function fileRoutes(app) {
  const { db, config } = app;
  const auth = { onRequest: [app.authenticate] };

  app.addContentTypeParser('application/octet-stream', { parseAs: 'buffer', bodyLimit: config.limits.uploadBytes },
    (req, body, done) => done(null, body));

  // Autorização em nível de objeto (BOLA/IDOR): o filtro por usuário está DENTRO da consulta.
  const accessible = (fileId, userId) => db.prepare(`SELECT f.* FROM files f WHERE f.id = ? AND (f.owner_id = ?
      OR EXISTS (SELECT 1 FROM shares s WHERE s.file_id = f.id AND s.user_id = ?))`).get(fileId, userId, userId);
  const owned = (fileId, userId) => db.prepare('SELECT * FROM files WHERE id = ? AND owner_id = ?').get(fileId, userId);

  app.post('/files', {
    ...auth, bodyLimit: config.limits.uploadBytes,
    schema: { headers: { type: 'object', required: ['x-file-name'], properties: { 'x-file-name': { type: 'string', minLength: 1, maxLength: 2400 } } } },
  }, async (req, reply) => {
    if (!req.headers['content-type']?.startsWith('application/octet-stream')) {
      throw new HttpError(415, 'unsupported_media_type', 'Envie o arquivo como application/octet-stream');
    }
    const body = req.body;
    if (!Buffer.isBuffer(body) || body.length === 0) throw new HttpError(400, 'empty_file', 'Arquivo vazio');
    const name = sanitizeName(req.headers['x-file-name']);
    if (!name) throw new HttpError(400, 'invalid_name', 'Nome de arquivo inválido');
    const mime = detectMime(body);
    if (!mime) {
      app.audit(req, { actor: req.user.id, action: 'file.upload', outcome: 'rejected_type' });
      throw new HttpError(415, 'unsupported_type', 'Tipo de arquivo não permitido (aceitos: PDF, PNG, JPEG, texto)');
    }
    const { n, bytes } = db.prepare('SELECT COUNT(*) AS n, COALESCE(SUM(size), 0) AS bytes FROM files WHERE owner_id = ?').get(req.user.id);
    if (n >= config.limits.maxFilesPerUser || bytes + body.length > config.limits.maxBytesPerUser) {
      throw new HttpError(403, 'quota_exceeded', 'Cota de armazenamento atingida');
    }

    const id = randomUUID();
    const enc = envelopeEncrypt(config.keyring, body, id);
    const row = { id, owner_id: req.user.id, name, mime, size: body.length, sha256: sha256(body), created_at: Date.now() };
    db.prepare(`INSERT INTO files (id, owner_id, name, mime, size, sha256, key_id, wrapped_dek, iv, tag, ciphertext, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(id, row.owner_id, name, mime, row.size, row.sha256, enc.keyId, enc.wrappedDek, enc.iv, enc.tag, enc.ciphertext, row.created_at);
    app.audit(req, { actor: req.user.id, action: 'file.upload', target: id, outcome: 'success', details: { size: row.size, mime } });
    return reply.code(201).send(toDto(row, req.user.id));
  });

  app.get('/files', auth, async (req) => {
    const rows = db.prepare(`SELECT id, owner_id, name, mime, size, sha256, created_at FROM files WHERE owner_id = ?
      UNION SELECT f.id, f.owner_id, f.name, f.mime, f.size, f.sha256, f.created_at FROM files f
      JOIN shares s ON s.file_id = f.id WHERE s.user_id = ?
      ORDER BY created_at DESC LIMIT 500`).all(req.user.id, req.user.id);
    return rows.map((r) => toDto(r, req.user.id));
  });

  app.get('/files/:id', { ...auth, schema: { params: idParams } }, async (req) => {
    const f = accessible(req.params.id, req.user.id);
    if (!f) throw NOT_FOUND(); // 404 também para "existe mas não é seu": não revela existência
    const dto = toDto(f, req.user.id);
    if (dto.owned) {
      dto.sharedWith = db.prepare('SELECT u.id, u.email FROM shares s JOIN users u ON u.id = s.user_id WHERE s.file_id = ?').all(f.id)
        .map((r) => ({ id: r.id, email: r.email }));
    }
    return dto;
  });

  app.get('/files/:id/content', { ...auth, schema: { params: idParams } }, async (req, reply) => {
    const f = accessible(req.params.id, req.user.id);
    if (!f) {
      app.audit(req, { actor: req.user.id, action: 'file.download', target: req.params.id, outcome: 'denied' });
      throw NOT_FOUND();
    }
    const plain = envelopeDecrypt(config.keyring, f);
    if (sha256(plain) !== f.sha256) {
      req.log.error({ fileId: f.id }, 'falha de integridade do arquivo');
      throw new Error('integrity');
    }
    app.audit(req, { actor: req.user.id, action: 'file.download', target: f.id, outcome: 'success' });
    const ascii = f.name.replace(/[^\x20-\x7e]/g, '_').replace(/["\\;]/g, '_');
    reply
      .header('Content-Type', f.mime === 'text/plain' ? 'text/plain; charset=utf-8' : f.mime)
      .header('Content-Disposition', `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(f.name).replace(/['()*!]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`)}`)
      .header('Content-Security-Policy', "sandbox; default-src 'none'");
    return reply.send(plain);
  });

  app.delete('/files/:id', { ...auth, schema: { params: idParams } }, async (req, reply) => {
    const r = db.prepare('DELETE FROM files WHERE id = ? AND owner_id = ?').run(req.params.id, req.user.id);
    app.audit(req, { actor: req.user.id, action: 'file.delete', target: req.params.id, outcome: r.changes ? 'success' : 'denied' });
    if (!r.changes) throw NOT_FOUND();
    return reply.code(204).send();
  });

  app.post('/files/:id/shares', {
    ...auth,
    schema: { params: idParams, body: { type: 'object', required: ['email'], additionalProperties: false, properties: { email: EMAIL } } },
  }, async (req, reply) => {
    const f = owned(req.params.id, req.user.id);
    if (!f) throw NOT_FOUND();
    const email = normEmail(req.body.email);
    if (email === req.user.email) throw new HttpError(400, 'self_share', 'Não é possível compartilhar consigo mesmo');
    const target = db.prepare("SELECT id FROM users WHERE email = ? AND status = 'active'").get(email);
    if (target) db.prepare('INSERT OR IGNORE INTO shares (file_id, user_id, created_at) VALUES (?, ?, ?)').run(f.id, target.id, Date.now());
    app.audit(req, { actor: req.user.id, action: 'file.share', target: f.id, outcome: target ? 'success' : 'no_such_user' });
    // Resposta idêntica exista ou não o destinatário: o compartilhamento não serve para enumerar e-mails.
    return reply.code(202).send({ message: 'Se o destinatário tiver conta ativa, ele passará a ver o arquivo.' });
  });

  app.delete('/files/:id/shares/:userId', {
    ...auth,
    schema: { params: { type: 'object', required: ['id', 'userId'], additionalProperties: false, properties: { id: UUID, userId: UUID } } },
  }, async (req, reply) => {
    const f = owned(req.params.id, req.user.id);
    if (!f) throw NOT_FOUND();
    db.prepare('DELETE FROM shares WHERE file_id = ? AND user_id = ?').run(f.id, req.params.userId);
    app.audit(req, { actor: req.user.id, action: 'file.unshare', target: f.id, outcome: 'success', details: { userId: req.params.userId } });
    return reply.code(204).send();
  });
}
