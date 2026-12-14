# Cofre Digital — Arquitetura

## Objetivo
API HTTP para guardar documentos (PDF, PNG, JPEG, texto) **criptografados em repouso**,
com autenticação forte (Argon2id + TOTP), compartilhamento só-leitura entre usuários,
trilha de auditoria à prova de adulteração e scripts de backup/restauração testados.

## Stack (decisões e justificativas)
| Camada | Escolha | Por quê |
|---|---|---|
| Runtime | Node.js 26 | Única linguagem disponível na máquina; `node:sqlite`, `node:test` e `node:crypto` embutidos reduzem dependências |
| HTTP | Fastify 5 | Validação JSON-Schema nativa (Ajv), logger estruturado (pino) com redação, mantido ativamente |
| Banco | SQLite (`node:sqlite`) | Sem servidor extra; backup via `VACUUM INTO`. Para multi-instância: migrar para PostgreSQL (ver riscos) |
| Senhas | Argon2id (`@node-rs/argon2`), m=19 MiB, t=2, p=1 | Parâmetros mínimos recomendados pela OWASP Password Storage Cheat Sheet |
| MFA | TOTP RFC 6238 (`otpauth`) | Padrão aberto; compatível com qualquer app autenticador |
| Criptografia | AES-256-GCM, envelope (DEK por arquivo, embrulhada por KEK) | AEAD padrão; nenhum algoritmo próprio |
| Rate limit | `@fastify/rate-limit` | Mantido pela equipe Fastify |
| CORS | `@fastify/cors` com allowlist | Por padrão nenhuma origem cruzada é aceita |

## Componentes
```
            ┌──────────── cliente (app/CLI) ────────────┐
            │  Authorization: Bearer <token opaco>      │
            └──────────────────┬────────────────────────┘
                     TLS 1.2+  │ (direto ou via proxy reverso)
┌──────────────────────────────▼──────────────────────────────────┐
│ Fastify                                                           │
│  hooks: request-id → headers de segurança → rate limit → CORS     │
│  ┌──────────┐ ┌───────────┐ ┌───────────┐ ┌──────────┐ ┌───────┐ │
│  │ auth     │ │ files     │ │ admin     │ │ health   │ │metrics│ │
│  │ register │ │ upload    │ │ users     │ │ /healthz │ │(token)│ │
│  │ login/MFA│ │ download  │ │ status    │ │ /readyz  │ └───────┘ │
│  │ sessões  │ │ share     │ │ audit     │ └──────────┘           │
│  └────┬─────┘ └────┬──────┘ └────┬──────┘                         │
│       │  guard (sessão, ociosidade, expiração absoluta, papel)     │
│  ┌────▼────────────▼─────────────▼─────┐   ┌──────────────────┐   │
│  │ passwords · totp · crypto · audit   │──▶│ keyring (env)     │   │
│  └────────────────┬────────────────────┘   └──────────────────┘   │
└───────────────────┼───────────────────────────────────────────────┘
                    ▼
          SQLite (WAL) — users, sessions, files(ciphertext), shares,
                         recovery_codes, audit_log, schema_migrations
                    ▼
          scripts: migrate · backup (cifrado) · restore · rotate-keys
```

## Fluxo de dados sensíveis
1. **Senha** → chega por TLS → validada (política) → Argon2id → só o hash é gravado. Nunca é logada (redação pino).
2. **Token de sessão** → 32 bytes aleatórios devolvidos uma vez → no banco só o SHA-256.
3. **Segredo TOTP** → cifrado com a KEK ativa antes de gravar.
4. **Arquivo** → tipo verificado pelos bytes mágicos → DEK aleatória → AES-256-GCM → DEK embrulhada pela KEK → grava ciphertext + iv + tag + `key_id`. SHA-256 do texto claro guardado para integridade.
5. **Download** → checagem de acesso (dono ou compartilhamento) → decifra → `Content-Disposition: attachment`, `nosniff`, `CSP: sandbox`.
6. **Auditoria** → cada evento encadeado por HMAC-SHA256 (`prev_hash`), verificável em `/api/v1/admin/audit/verify`.

## Interface web e sessão por cookie
- `src/routes/web.js` serve três arquivos fixos de `public/` (lidos na inicialização; não há servidor de diretório).
  CSP das páginas: `default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'` — nada inline, nada de terceiros. Todo texto vindo da API entra no DOM por `textContent`.
- Login com o header `X-Cofre-Web: 1` grava o token num cookie (`cofre_sid`; `__Host-cofre_sid` + `Secure` com TLS ou em produção), `HttpOnly`, `SameSite=Strict`, e **não** devolve o token no corpo.
- Anti-CSRF com cookie: métodos que alteram estado exigem `X-Cofre-Web: 1` (header fora da allowlist CORS → preflight recusado para outras origens) e, se o navegador enviar `Sec-Fetch-Site`, que seja `same-origin`. O login web passa pela mesma verificação (anti login-CSRF).
- Se `Authorization` estiver presente, só ele vale (sem cair para o cookie). Clientes de API seguem com Bearer, sem mudança.

## Inventário de endpoints
| Método | Rota | Auth | Papel |
|---|---|---|---|
| GET | / , /app.js, /app.css | — | interface web (CSP própria: só `'self'`) |
| POST | /api/v1/auth/register | — | — |
| POST | /api/v1/auth/login | — | — |
| POST | /api/v1/auth/logout | sessão | user |
| GET | /api/v1/me | sessão | user |
| POST | /api/v1/auth/password | sessão + senha atual (+ TOTP se MFA ativo) | user |
| POST | /api/v1/auth/mfa/setup | sessão + senha | user |
| POST | /api/v1/auth/mfa/enable | sessão + TOTP | user |
| POST | /api/v1/auth/mfa/disable | sessão + senha + TOTP | user |
| GET | /api/v1/auth/sessions | sessão | user |
| DELETE | /api/v1/auth/sessions/:id | sessão | user (só as próprias) |
| POST | /api/v1/files | sessão | user |
| GET | /api/v1/files | sessão | user |
| GET | /api/v1/files/:id | sessão | dono ou compartilhado |
| GET | /api/v1/files/:id/content | sessão | dono ou compartilhado |
| DELETE | /api/v1/files/:id | sessão | dono |
| POST | /api/v1/files/:id/shares | sessão | dono |
| DELETE | /api/v1/files/:id/shares/:userId | sessão | dono |
| GET | /api/v1/admin/users | sessão | admin **com MFA** |
| POST | /api/v1/admin/users/:id/status | sessão | admin **com MFA** |
| POST | /api/v1/admin/users/:id/unlock | sessão | admin **com MFA** |
| POST | /api/v1/admin/users/:id/mfa-reset | sessão | admin **com MFA** |
| GET | /api/v1/admin/audit | sessão | admin **com MFA** |
| GET | /api/v1/admin/audit/verify | sessão | admin **com MFA** |
| GET | /healthz, /readyz | — | — |
| GET | /metrics | `METRICS_TOKEN` | operador |

## Fora do escopo desta versão (declarado, não esquecido)
- Recuperação de senha por e-mail: não há infraestrutura de e-mail. Recuperação de acesso: códigos de recuperação do MFA; perda total do segundo fator → `POST /admin/users/:id/mfa-reset` após verificação de identidade fora do sistema.
- Interface web além do básico: compartilhar, ativar MFA (QR code), sessões abertas e painel admin ainda são só pela API.
- PostgreSQL / múltiplas instâncias: o rate limit e o SQLite são locais ao processo.
