# Modelo de ameaças (STRIDE) e matriz de riscos

Ativos: documentos dos usuários, credenciais (hash de senha, segredo TOTP, tokens), chaves (KEK, chave de auditoria, chave de backup), trilha de auditoria.
Atores: visitante anônimo, usuário autenticado malicioso, admin comprometido, atacante com cópia do banco/backup, operador.

| # | Ameaça (STRIDE) | Vetor | Controle | Prob. | Impacto | Prioridade |
|---|---|---|---|---|---|---|
| T1 | S — credential stuffing / força bruta | /auth/login | rate limit por IP + bloqueio por conta, Argon2id, MFA | Alta | Alto | S1 |
| T2 | S — enumeração de usuários | login, register | mensagens e tempos iguais (hash fictício), register sempre 202 | Média | Médio | S3 |
| T3 | S — roubo de token de sessão | logs, vazamento | token opaco, só SHA-256 no banco, redação de logs, expiração ociosa/absoluta, revogação | Média | Alto | S2 |
| T4 | S — bypass de MFA | login sem TOTP, replay | sessão só é criada após MFA; replay do mesmo passo TOTP bloqueado; códigos de recuperação de uso único | Média | Alto | S1 |
| T5 | T — adulteração da auditoria | acesso ao banco | cadeia HMAC com chave fora do banco; endpoint de verificação | Baixa | Médio | S3 |
| T6 | R — negação de ações | — | auditoria de login, MFA, upload, download, share, admin | Média | Médio | S3 |
| T7 | I — IDOR / BOLA em arquivos | /files/:id | toda consulta filtra por dono OU compartilhamento; 404 em vez de 403 | Alta | Crítico | S0 |
| T8 | I — vazamento por cópia do banco/backup | disco, backup | AES-256-GCM em repouso (envelope), backup cifrado, chaves fora do banco | Média | Crítico | S1 |
| T9 | I — XSS via arquivo enviado | download de HTML/SVG | allowlist por bytes mágicos (sem HTML/SVG), `attachment`, `nosniff`, `CSP: sandbox` | Média | Alto | S2 |
| T10 | I — exposição em erros | 500 | handler genérico, sem stack trace | Média | Médio | S3 |
| T11 | D — upload gigante / flood | /files, global | bodyLimit 5 MiB (upload) e 64 KiB (JSON), rate limit global | Alta | Médio | S2 |
| T12 | D — DoS por Argon2 | login em massa | rate limit antes do hash | Média | Médio | S2 |
| T13 | D — bloqueio malicioso de contas | lockout | bloqueio curto (15 min) + rate limit por IP | Média | Baixo | S4 |
| T14 | E — escalada vertical | /admin | papel checado no servidor + admin exige MFA ativo; mass assignment bloqueado (`additionalProperties:false`) | Média | Crítico | S0 |
| T15 | E — SQL injection | todas as consultas | 100% prepared statements; nenhuma concatenação | Baixa | Crítico | S0 |
| T16 | Path traversal via nome de arquivo | X-File-Name | nome só é metadado (nunca caminho), sanitizado | Baixa | Alto | S2 |
| T17 | Cadeia de suprimentos | npm | poucas dependências, versões exatas, lockfile, `npm audit`, SBOM | Média | Alto | S2 |
| T18 | Perda de dados | falha de disco | backup cifrado + verificação + teste de restauração automatizado | Média | Crítico | S1 |
| T19 | CSRF | — | N/A: autenticação por header Bearer, não por cookie | — | — | — |
| T21 | T/E — CSRF contra a sessão web por cookie | site malicioso aberto no mesmo navegador | SameSite=Strict + header `X-Cofre-Web` (força preflight CORS, recusado) + `Sec-Fetch-Site`; login web com a mesma checagem | Média | Alto | S1 |
| T22 | I/E — XSS na interface roubando a sessão | nome de arquivo malicioso, conteúdo injetado | cookie HttpOnly (token inacessível ao JS), CSP sem inline/terceiros, `textContent` em todo dado da API | Média | Alto | S1 |
| T20 | SSRF / XXE / desserialização | — | N/A: a API não busca URLs, não processa XML nem desserializa objetos | — | — | — |

## Riscos residuais conhecidos
- **R1** SQLite e rate limit em memória são locais a um processo: escalar horizontalmente exige PostgreSQL + Redis.
- **R2** Admin com acesso ao servidor e às variáveis de ambiente pode decifrar tudo (KEK no ambiente). Mitigação futura: KMS/HSM.
- **R3** Sem verificação de senha vazada (HIBP) porque exigiria serviço externo; há só uma lista local de senhas comuns.
- **R4** Sem antivírus nos uploads. Os arquivos ficam restritos a 4 tipos e sempre baixados como anexo.
