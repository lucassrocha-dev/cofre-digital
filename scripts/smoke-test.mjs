// Varredura ponta a ponta contra o SERVIDOR REAL (processo separado), com chaves e banco descartáveis
// numa pasta temporária. Não toca em data/ nem no seu keys.env.   Uso: npm run smoke
import { spawn, spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, existsSync, rmSync } from 'node:fs';
import { randomBytes } from 'node:crypto';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { totpNow } from '../src/security.js';

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const dir = mkdtempSync(path.join(tmpdir(), 'cofre-smoke-'));
const PORT = process.env.SMOKE_PORT || '3461';
const k = () => randomBytes(32).toString('base64');
const env = {
  ...process.env, NODE_ENV: 'development', HOST: '127.0.0.1', PORT, TRUST_PROXY: '', CORS_ORIGINS: '',
  DB_PATH: path.join(dir, 'cofre.db'), AUDIT_ANCHOR_FILE: path.join(dir, 'anchor.json'),
  COFRE_KEYS: `k1:${k()}`, COFRE_ACTIVE_KEY: 'k1', AUDIT_HMAC_KEY: k(), BACKUP_KEY: k(),
  METRICS_TOKEN: randomBytes(24).toString('hex'), LOG_LEVEL: 'warn', BACKUP_RETENTION: '7',
};
const B = `http://127.0.0.1:${PORT}`;
const results = [];
const check = (name, ok, extra = '') => {
  results.push(ok);
  console.log(`${ok ? '  ok   ' : '  FALHOU'} ${name}${!ok && extra ? ` — ${extra}` : ''}`);
};
const section = (t) => console.log(`\n${t}`);
const run = (script, args = [], extraEnv = {}) =>
  spawnSync(process.execPath, [script, ...args], { cwd: ROOT, env: { ...env, ...extraEnv }, encoding: 'utf8' });
const lastLine = (r) => `${r.stdout}${r.stderr}`.trim().split('\n').pop();

let srv;
async function start() {
  srv = spawn(process.execPath, ['src/server.js'], { cwd: ROOT, env, stdio: 'ignore' });
  for (let i = 0; i < 60; i++) {
    try { if ((await fetch(`${B}/healthz`)).ok) return; } catch { /* ainda subindo */ }
    await new Promise((r) => setTimeout(r, 150));
  }
  throw new Error(`servidor não subiu na porta ${PORT} (porta ocupada? use SMOKE_PORT=outra)`);
}
const stop = () => new Promise((r) => { srv.once('exit', r); srv.kill(); });
async function call(method, url, { token, body, headers = {}, raw } = {}) {
  const h = { ...headers };
  if (token) h.authorization = `Bearer ${token}`;
  if (body !== undefined) h['content-type'] = 'application/json';
  const res = await fetch(B + url, { method, headers: h, body: raw ?? (body === undefined ? undefined : JSON.stringify(body)) });
  const text = await res.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  return { s: res.status, data, h: res.headers };
}
const upload = (token, content, name) => call('POST', '/api/v1/files', {
  token, raw: content, headers: { 'content-type': 'application/octet-stream', 'x-file-name': encodeURIComponent(name) },
});

const PW = 'lanterna verde rio quieto';
console.log(`Cofre Digital — varredura ponta a ponta (pasta temporária: ${dir})`);
try {
  await start();

  section('Plataforma');
  check('/healthz', (await call('GET', '/healthz')).s === 200);
  check('/readyz (banco + migrações)', (await call('GET', '/readyz')).s === 200);
  check('/metrics sem token responde 404', (await call('GET', '/metrics')).s === 404);
  check('/metrics com token', (await call('GET', '/metrics', { headers: { authorization: `Bearer ${env.METRICS_TOKEN}` } })).s === 200);
  const page = await call('GET', '/');
  check('interface web servida com CSP própria', page.s === 200 && /script-src 'self'/.test(page.h.get('content-security-policy')));
  check('headers HSTS, nosniff e X-Frame-Options', Boolean(page.h.get('strict-transport-security'))
    && page.h.get('x-content-type-options') === 'nosniff' && page.h.get('x-frame-options') === 'DENY');

  section('Contas e login');
  check('cadastro de Ana', (await call('POST', '/api/v1/auth/register', { body: { email: 'ana@exemplo.com', password: PW } })).s === 202);
  check('cadastro de Bruno', (await call('POST', '/api/v1/auth/register', { body: { email: 'bruno@exemplo.com', password: PW } })).s === 202);
  check('e-mail repetido recebe a mesma resposta (não revela contas)',
    (await call('POST', '/api/v1/auth/register', { body: { email: 'ana@exemplo.com', password: PW } })).s === 202);
  check('senha fraca é recusada', (await call('POST', '/api/v1/auth/register', { body: { email: 'c@exemplo.com', password: 'curta' } })).s === 400);
  check('senha errada responde 401', (await call('POST', '/api/v1/auth/login', { body: { email: 'ana@exemplo.com', password: 'errada errada errada' } })).s === 401);
  const ta = (await call('POST', '/api/v1/auth/login', { body: { email: 'ana@exemplo.com', password: PW } })).data.token;
  const tb = (await call('POST', '/api/v1/auth/login', { body: { email: 'bruno@exemplo.com', password: PW } })).data.token;
  check('login de Ana e Bruno', Boolean(ta && tb));
  check('sem token responde 401', (await call('GET', '/api/v1/files')).s === 401);

  section('Arquivos');
  const up = await upload(ta, 'documento secreto da ana\n', 'relatório.txt');
  check('envio de texto com acento no nome', up.s === 201 && up.data.name === 'relatório.txt', String(up.s));
  const png = Buffer.concat([Buffer.from('89504e470d0a1a0a0000000d49484452', 'hex'), Buffer.alloc(13), Buffer.from('0000000049454e44ae426082', 'hex')]);
  const upPng = await upload(ta, png, 'foto.png');
  check('envio de PNG', upPng.s === 201 && upPng.data.mime === 'image/png', String(upPng.s));
  check('executável disfarçado de .pdf é recusado', (await upload(ta, Buffer.from('MZ\x90\x00 executavel'), 'fatura.pdf')).s === 415);
  check('texto com HTML ativo é recusado', (await upload(ta, '<script>alert(1)</script>', 'x.txt')).s === 415);
  const dl = await fetch(`${B}/api/v1/files/${up.data.id}/content`, { headers: { authorization: `Bearer ${ta}` } });
  check('download devolve o conteúdo original', (await dl.text()) === 'documento secreto da ana\n');
  check('download vem como anexo e em sandbox', /attachment/.test(dl.headers.get('content-disposition')) && /sandbox/.test(dl.headers.get('content-security-policy')));
  check('Bruno não vê o arquivo de Ana (404)', (await call('GET', `/api/v1/files/${up.data.id}`, { token: tb })).s === 404);
  check('Ana compartilha com Bruno', (await call('POST', `/api/v1/files/${up.data.id}/shares`, { token: ta, body: { email: 'bruno@exemplo.com' } })).s === 202);
  const lb = await call('GET', '/api/v1/files', { token: tb });
  check('Bruno passa a ver, sem ser dono', lb.data.length === 1 && lb.data[0].owned === false);
  check('Bruno não consegue excluir (404)', (await call('DELETE', `/api/v1/files/${up.data.id}`, { token: tb })).s === 404);
  const dbBytes = Buffer.concat([readFileSync(env.DB_PATH), existsSync(`${env.DB_PATH}-wal`) ? readFileSync(`${env.DB_PATH}-wal`) : Buffer.alloc(0)]);
  check('o conteúdo NÃO aparece em claro no banco', !dbBytes.includes('documento secreto'));

  section('Autenticador (MFA) e administração');
  const setup = await call('POST', '/api/v1/auth/mfa/setup', { token: ta, body: { password: PW } });
  const en = await call('POST', '/api/v1/auth/mfa/enable', { token: ta, body: { totp: totpNow(setup.data.secret) } });
  check('ativar MFA devolve 10 códigos de recuperação', en.s === 200 && en.data.recoveryCodes?.length === 10, String(en.s));
  check('login só com senha passa a pedir o código',
    (await call('POST', '/api/v1/auth/login', { body: { email: 'ana@exemplo.com', password: PW } })).data.error === 'mfa_required');
  const rc = en.data.recoveryCodes[0];
  const rec = await call('POST', '/api/v1/auth/login', { body: { email: 'ana@exemplo.com', password: PW, recoveryCode: rc } });
  check('login com código de recuperação', rec.s === 200);
  check('código de recuperação não pode ser reutilizado',
    (await call('POST', '/api/v1/auth/login', { body: { email: 'ana@exemplo.com', password: PW, recoveryCode: rc } })).s === 401);
  const ta2 = rec.data.token;
  check('quem não é admin é barrado em /admin (403)', (await call('GET', '/api/v1/admin/users', { token: ta2 })).s === 403);
  check('script promote-admin', run('scripts/promote-admin.mjs', ['ana@exemplo.com']).status === 0);
  check('admin com MFA lista usuários', (await call('GET', '/api/v1/admin/users', { token: ta2 })).data.length === 2);
  const av = await call('GET', '/api/v1/admin/audit/verify', { token: ta2 });
  check('trilha de auditoria íntegra', av.data.ok === true, JSON.stringify(av.data));

  section('Interface web (sessão por cookie)');
  const wl = await fetch(`${B}/api/v1/auth/login`, {
    method: 'POST', headers: { 'content-type': 'application/json', 'x-cofre-web': '1' },
    body: JSON.stringify({ email: 'bruno@exemplo.com', password: PW }),
  });
  const setCookie = wl.headers.get('set-cookie') ?? '';
  const cookie = setCookie.split(';')[0];
  check('login web grava cookie HttpOnly e não expõe o token', /HttpOnly/.test(setCookie) && !(await wl.json()).token);
  check('o cookie abre /me', (await call('GET', '/api/v1/me', { headers: { cookie } })).s === 200);
  check('cookie sem o header da interface não altera nada (CSRF → 403)', (await call('POST', '/api/v1/auth/logout', { headers: { cookie } })).s === 403);

  section('Operação: backup, restauração, rotação de chaves');
  await stop();
  const bdir = path.join(dir, 'backups');
  const bk = run('scripts/backup.mjs', [bdir]);
  check('backup criptografado + verificação automática', bk.status === 0, lastLine(bk));
  const bfile = path.join(bdir, readdirSync(bdir).find((f) => f.endsWith('.enc')));
  check('o arquivo de backup não tem dados em claro', !readFileSync(bfile).includes('ana@exemplo.com'));
  check('restauração sem CONFIRM_RESTORE=yes é recusada', run('scripts/restore.mjs', [bfile]).status !== 0);
  const rs = run('scripts/restore.mjs', [bfile], { CONFIRM_RESTORE: 'yes' });
  check('restauração confirmada', rs.status === 0, lastLine(rs));
  const k2 = k();
  const rot = run('scripts/rotate-keys.mjs', [], { COFRE_KEYS: `${env.COFRE_KEYS},k2:${k2}`, COFRE_ACTIVE_KEY: 'k2' });
  check('rotação de chave k1 → k2', rot.status === 0, lastLine(rot));
  env.COFRE_KEYS = `${env.COFRE_KEYS},k2:${k2}`;
  env.COFRE_ACTIVE_KEY = 'k2';
  check('script purge', run('scripts/purge.mjs').status === 0);
  check('script migrate status', run('scripts/migrate.mjs', ['status']).status === 0);

  await start();
  const tb2 = (await call('POST', '/api/v1/auth/login', { body: { email: 'bruno@exemplo.com', password: PW } })).data.token;
  check('a restauração revogou as sessões antigas', (await call('GET', '/api/v1/me', { token: tb })).s === 401);
  const dl2 = await fetch(`${B}/api/v1/files/${up.data.id}/content`, { headers: { authorization: `Bearer ${tb2}` } });
  check('depois de restaurar e trocar a chave, o arquivo ainda abre', dl2.status === 200 && (await dl2.text()) === 'documento secreto da ana\n');
  await stop();
  const prod = spawnSync(process.execPath, ['src/server.js'], {
    cwd: ROOT, env: { ...env, NODE_ENV: 'production', HOST: '0.0.0.0' }, encoding: 'utf8', timeout: 15000,
  });
  check('em produção, exposto na rede sem HTTPS, o servidor se recusa a subir', prod.status === 1);
} catch (e) {
  check('execução da varredura', false, e.stack);
  try { srv?.kill(); } catch { /* já parado */ }
}
const failed = results.filter((ok) => !ok).length;
console.log(`\n${results.length - failed} de ${results.length} verificações passaram.`);
if (!failed) rmSync(dir, { recursive: true, force: true });
else console.log(`Arquivos da execução mantidos para análise em: ${dir}`);
process.exit(failed ? 1 : 0);
