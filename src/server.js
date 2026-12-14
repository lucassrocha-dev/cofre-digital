// Ponto de entrada. HTTPS nativo (TLS 1.2+) quando TLS_CERT_FILE/TLS_KEY_FILE estão definidos;
// caso contrário, escuta só em 127.0.0.1 esperando um proxy reverso com TLS (ver docs/03-operacao.md).
import fs from 'node:fs';
import { loadConfig } from './config.js';
import { openDb, migrateUp } from './db.js';
import { buildApp } from './app.js';

const config = loadConfig();
if (config.env === 'production' && !config.tls && config.host !== '127.0.0.1' && !config.trustProxy) {
  console.error('Recusando iniciar: produção exposta sem TLS e sem proxy reverso confiável.');
  process.exit(1);
}

const https = config.tls ? {
  cert: fs.readFileSync(config.tls.certFile),
  key: fs.readFileSync(config.tls.keyFile),
  minVersion: 'TLSv1.2',            // TLS 1.0/1.1 desativados (proteção contra downgrade)
  honorCipherOrder: true,
} : null;

const db = openDb(config.dbPath);
migrateUp(db);
const app = await buildApp({ config, db, https });
await app.listen({ host: config.host, port: config.port });

const shutdown = async (sig) => {
  app.log.info({ sig }, 'encerrando');
  await app.close();
  db.close();
  process.exit(0);
};
process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
