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
