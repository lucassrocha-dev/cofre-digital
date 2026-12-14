// Erro HTTP com mensagem segura para o cliente + schemas compartilhados.
export class HttpError extends Error {
  constructor(status, code, message, details) {
    super(message); this.statusCode = status; this.code = code; this.expose = true;
    if (details) this.details = details;
  }
}

export const UUID = { type: 'string', pattern: '^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$' };
export const EMAIL = { type: 'string', minLength: 3, maxLength: 254, pattern: '^[^\\s@<>"]+@[^\\s@<>"]+\\.[^\\s@<>"]+$' };
export const PASSWORD = { type: 'string', minLength: 1, maxLength: 1024 };
export const TOTP = { type: 'string', pattern: '^[0-9]{6}$' };
export const idParams = { type: 'object', required: ['id'], additionalProperties: false, properties: { id: UUID } };

export const normEmail = (e) => e.trim().toLowerCase();

// ---------- sessão web por cookie ----------
// A interface web não guarda token em JavaScript: o login com o header WEB_HEADER grava um cookie
// HttpOnly + SameSite=Strict. Requisições que alteram estado via cookie exigem esse header (que força
// preflight CORS, recusado para origens fora da allowlist) e Sec-Fetch-Site same-origin quando presente.
export const WEB_HEADER = 'x-cofre-web';
export const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

export function sessionCookieName(secure) {
  return secure ? '__Host-cofre_sid' : 'cofre_sid';
}

export function serializeSessionCookie(name, value, maxAgeSec, secure) {
  return `${name}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAgeSec}${secure ? '; Secure' : ''}`;
}

/**
 * Lê um cookie pelo nome sem dependências. Retorna null se ausente OU repetido: um cookie com o mesmo
 * nome plantado por subdomínio vizinho ("cookie tossing") não pode escolher a sessão usada.
 */
export function readCookie(header, name) {
  if (typeof header !== 'string') return null;
  let found = null;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) {
      if (found !== null) return null;
      found = part.slice(i + 1).trim();
    }
  }
  return found;
}
