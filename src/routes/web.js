// Interface web: três arquivos estáticos lidos uma vez na inicialização (sem servir diretório arbitrário).
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', '..', 'public');

// Só recursos da própria origem; nada inline, nada de terceiros.
export const WEB_CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
  + "connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'";

const ASSETS = [
  { url: '/', file: 'index.html', type: 'text/html; charset=utf-8' },
  { url: '/app.js', file: 'app.js', type: 'text/javascript; charset=utf-8' },
  { url: '/app.css', file: 'app.css', type: 'text/css; charset=utf-8' },
];

export default async function webRoutes(app) {
  for (const a of ASSETS) {
    const body = readFileSync(path.join(PUBLIC_DIR, a.file));
    app.get(a.url, async (req, reply) => reply
      .header('Content-Type', a.type)
      .header('Content-Security-Policy', WEB_CSP)
      .send(body));
  }
}
