# Relatório de fases: Cofre Digital

Versão auditada: commit `6a8ed3c` e posteriores. Data: 2026-12-14.
Escopo dos testes: aplicação local, banco em memória ou em arquivo temporário, dados sintéticos. **Não houve** teste contra infraestrutura real, rede pública, certificado público nem carga acima de 200 requisições simultâneas.
**Não declaramos o sistema "100% seguro".** Segurança absoluta não pode ser comprovada; abaixo está o que foi provado e o que não foi.

Legenda: 🟢 VERDE = aprovado com evidência · 🟡 AMARELO = pendência de baixo impacto ou risco aceito · 🔴 VERMELHO = falha · ⚪ CINZA = sem evidência.

## Evidências executáveis
- `npm test`: **97 testes, 97 passam, 0 pulados** (8 arquivos). 13 cobrem a interface web: CSP das páginas, cookie HttpOnly/SameSite, CSRF, logout, invalidação de sessões web, cookie repetido, cookie atrás de proxy e nomes não latinos. Três sabotagens deliberadas (sem checagem CSRF; cookie sem HttpOnly; aceitar cookie repetido) foram detectadas.
- Interface web verificada em navegador real: cadastro, login, envio por arrastar, download, exclusão e saída; `document.cookie` vazio na página; DELETE sem o header web → 403.

### Revisão adversarial da interface (2 revisores independentes, commit 386c216)
Nenhum achado S0–S2. Corrigidos:

| Sev. | Achado | Correção | Evidência |
|---|---|---|---|
| S3 | Cookie sem `__Host-` fora de produção: subdomínio vizinho podia plantar `cofre_sid` e o servidor usava o primeiro (reproduzido: login caía na conta do atacante) | cookie repetido → 401; `Secure` + `__Host-` também quando há TRUST_PROXY | testes "cookie repetido…", "atrás de proxy…"; sabotagem M3 detectada |
| S3 | Lista do usuário anterior podia reaparecer após troca de conta | lista limpa ao sair e em qualquer falha de listagem | navegador: 0 linhas após sair |
| S3 | "Você saiu" mesmo se o logout falhasse | só com 204/401; senão mostra erro e mantém a tela | navegador com rede derrubada |
| S4 | Nome com >~110 caracteres não latinos recusado com erro genérico | limite do header 1000 → 2400 (200 caracteres × 12 bytes codificados) | teste com 200 caracteres CJK e emoji |
| S4 | Sem código de recuperação no login web | o campo aceita 6 dígitos (autenticador) ou código de recuperação | lógica simples; **não exercitada em navegador** (exige MFA ativo) |
| S4 | Falhas silenciosas (`/me` 5xx, cookie não aceito após login, resposta não-JSON) | mensagens explícitas | revisão de código |
| S4 | Duplo envio / duplo clique em Excluir | trava durante a ação | navegador: dois drops → 1 arquivo |
| S5 | Foco após login; campo de código persistia ao trocar e-mail | foco no título; campo some ao editar o e-mail | navegador |

Aceitos como estão (S5): estáticos com `no-store` (custo só de desempenho), limite de 5 MB fixo na página (o servidor continua sendo a autoridade), abas sem navegação por setas, logout por Bearer não apaga um cookie de outra sessão.
- **Teste de mutação**: cada controle abaixo foi removido de propósito, e a suíte acusou a remoção em todos os casos (13 de 13):
  - Filtro de dono (IDOR).
  - Anti-replay de TOTP.
  - Exigência de MFA para admin.
  - `nosniff`.
  - Releitura do bloqueio após o Argon2.
  - Época de sessão.
  - `dummyVerify` (tempo igual).
  - Lista REDACT.
  - Âncora da auditoria.
  - Validação da retenção de backup.
  - TOTP na troca de senha.
  - `TRUST_PROXY=true`.
  - Contador atômico de falhas.
- `docs/evidencias/npm-audit.txt`: 0 vulnerabilidades. `docs/evidencias/sbom.cdx.json`: 57 componentes, licenças MIT, BSD-3 e ISC. `npm audit signatures`: assinaturas verificadas.
- Revisão adversarial independente, rodada 1: 3 revisores (red team de autenticação/autorização, red team de entradas/cripto/operação, auditor de evidências). Os achados estão na tabela abaixo.

## Estado por fase
| # | Fase | Estado | Evidência / pendência |
|---|---|---|---|
| 0 | Diagnóstico, arquitetura, ameaças | 🟢 | docs/01, docs/02 |
| 1 | HTTPS e transporte | 🟡 | TLS nativo testado em processo real: negocia 1.2+, recusa 1.1, envia HSTS. Recusa iniciar exposto sem TLS. **Pendente:** certificado público, renovação e cadeia dependem do deploy (Caddy documentado) e não foram testados aqui |
| 2 | Senhas e autenticação | 🟢 | Argon2id (m=19 MiB, t=2, p=1), rehash, TOTP anti-replay (inclusive concorrente), códigos de recuperação de uso único, anti-enumeração por mensagem **e tempo** (teste mede), reautenticação |
| 3 | Rate limit e abuso | 🟡 | Por IP, por rota, global e em 404; testados rajada, paralelo, outro IP e XFF. **Pendente:** contadores em memória (um processo só); IPv6 não é agrupado por /64 |
| 4 | Validação e sanitização | 🟡 | Schemas com `additionalProperties:false`, limites de tamanho, tipo por início e fim da estrutura, nome sanitizado. **Risco aceito:** arquivos poliglotas e sem antivírus; mitigado por `attachment` + `nosniff` + `CSP sandbox` |
| 5 | SQL injection e banco | 🟢 | 100% prepared statements; PoCs de SQLi em rota, corpo e caminho do VACUUM sem efeito. Privilégios por usuário de banco não se aplicam ao SQLite (proteção é a ACL do arquivo, ver fase 11) |
| 6 | Migrations e rollback | 🟢 | Up, down, reaplicação, drift de checksum, falha parcial revertida, migration irreversível bloqueia, dados preservados |
| 7 | Controle de acesso e sessões | 🟢 | IDOR/BOLA (404 uniforme), admin exige MFA, época de sessão, expiração ociosa e absoluta, limite de sessões. CSRF não se aplica (Bearer, sem cookies) |
| 8 | Secrets | 🟡 | Só variáveis de ambiente, validação de força e unicidade das chaves, `.gitignore`. **Pendente:** integração com gerenciador de secrets e varredura de secrets em CI (não há CI) |
| 9 | CORS e APIs | 🟢 | Allowlist exata (sufixo, `null` e curinga recusados), sem credenciais, preflight restrito, versionamento `/api/v1` |
| 10 | Logs e auditoria | 🟢 | Pino estruturado, `reqId`, redação provada, auditoria HMAC encadeada, triggers append-only, **âncora externa** detecta remoção do fim. Residual: âncora no mesmo host |
| 11 | Backups | 🟡 | Cifrado, manifesto, restauração **provada** (biblioteca e CLI), retenção validada, restore invalida sessões. **Pendente do operador:** agendamento, cópia externa imutável e ACL restrita no Windows (`icacls`, docs/03) |
| 12 | Criptografia | 🟡 | AES-256-GCM envelope, AAD por arquivo, rotação de KEK testada. **Pendente:** KMS/HSM; rotação de `BACKUP_KEY`/`AUDIT_HMAC_KEY`; a rotação re-embrulha a DEK sem recifrar o conteúdo |
| 13 | Dependências | 🟡 | 5 diretas com versão exata, lockfile, audit, SBOM, licenças, assinaturas. **Pendente:** pipeline de CI para repetir isso a cada mudança |
| 14 | **PMP** | ⚪ | O significado de "PMP" não foi definido na lista original e **não foi inventado**. Precisa de esclarecimento do responsável |
| 15 | Monitoramento | 🟡 | `/healthz`, `/readyz`, `/metrics` (protegido), métrica de falhas de login. **Pendente:** Prometheus e alertas não implantados (regras sugeridas em docs/03) |
| 16 | Recuperação de desastre | 🟡 | RTO 30 min / RPO 1 h definidos; perda total simulada em teste automatizado. **Pendente:** ensaio em máquina limpa |

**Parecer de prontidão:** apto para **homologação** (ambiente de testes com dados sintéticos). **Não** apto para produção até que sejam fechadas as pendências de deploy das fases 1, 11 e 15 e esclarecida a fase 14.

## Achados da revisão adversarial (rodada 1) e tratamento
| ID | Sev. | Achado | Status | Teste que comprova |
|---|---|---|---|---|
| RT1-C1 / RT2-C3 | S3 | Bloqueio de conta burlado por tentativas paralelas (contador não atômico) | ✅ Corrigido | `login: tentativas PARALELAS…`, `senha correta misturada…` |
| RT1-C2/C3 | S3 | Sessão criada em corrida com troca de senha/ativação de MFA sobrevivia | ✅ Corrigido (época de sessão + releitura) | `[C2]`, `[C3]` |
| RT1-C4 / RT2-C3 | S3 | Bloqueio usado para negar acesso à vítima | ✅ Mitigado (bloqueio por conta+IP, conta só com ≥50 falhas, desbloqueio pelo admin) | `outro IP não é afetado`, `ataque distribuído`, `admin: desbloqueio` |
| RT1-C5 / RT2-C6 | S4 | Sessões ilimitadas, sem limpeza; `target` de auditoria sem limite | ✅ Corrigido | `[C5] limite de sessões`, `target gigante é truncado` |
| RT1-C6 | S4 | Troca de senha sem TOTP; desativar MFA não revogava sessões | ✅ Corrigido | `[C6]`, `[C6b]` |
| RT2-C1 | **S2** | `BACKUP_RETENTION=0` apagava todos os backups | ✅ Corrigido | `[C1 red team 2] retenção…`, CLI |
| RT2-C2 | S3 | `TRUST_PROXY=true` permitia forjar IP | ✅ Corrigido (só IP/CIDR) | `TRUST_PROXY por CIDR` |
| RT2-C4 | S3 | ACL herdada no Windows; snapshot em claro com nome previsível | 🟡 Parcial: snapshot em diretório temporário privado, removido, sobras limpas; ACL documentada (ação do operador) | `sem snapshot em claro deixado para trás` |
| RT2-C5 | S3 | Restauração ressuscitava sessões e passos TOTP | ✅ Corrigido; arquivos apagados voltam (documentado) | `restauração invalida sessões` |
| RT2-C7 | S4 | Sem cota em bytes | ✅ Corrigido | `[C7] cota em bytes` |
| RT2-C8 | S4 | Detecção de tipo só pelo início | 🟡 Endurecido (fim da estrutura, marcação em qualquer posição, UTF-7); poliglotas aceitos como risco | unidade `detecção de tipo` |
| RT2-C9 | S5 | Config frouxa (token curto, chave duplicada, KEK = chave HMAC, `PORT=80abc`) | ✅ Corrigido | unidade `keyring e config…` |
| AUD-1 | S3 | Remoção do fim da auditoria não detectada | ✅ Corrigido (âncora) | `âncora externa`, endpoint |
| AUD-2 | — | Testes tautológicos (redação de logs, códigos de recuperação) | ✅ Reescritos e validados por mutação | mutação REDACT agora falha |
| AUD-3 | — | Sem testes de tempo, TLS, CLI, rehash, rate limit de cadastro | ✅ Criados | `server-cli.test.js`, `hardening.test.js` |
| AUD-4 | — | Documento prometia "reset por admin" inexistente | ✅ Implementado `POST /admin/users/:id/mfa-reset` e `/unlock` | `admin: desbloqueio manual e reset` |
| Hipóteses | S3–S5 | Não reproduzidas: IPv6 /64, symlink em /tmp no Linux, troca por backup antigo válido, slowloris | ⚪ Registradas como risco residual | — |

## Riscos residuais (aceitos ou pendentes)
R1 processo único (SQLite, rate limit em memória) · R2 KEK no ambiente (sem KMS) · R3 sem verificação de senha vazada (HIBP) · R4 sem antivírus · R5 âncora de auditoria no mesmo host · R6 backup antigo válido pode ser trocado por quem escreve em `backups/` · R7 IPv6 não agrupado · R8 cadastro aberto sem verificação de e-mail.

## Limites desta auditoria
- Foram executados 3 revisores adversariais independentes e teste de mutação, **não 50 agentes**. Para este tamanho de código, 50 agentes produziriam majoritariamente achados duplicados.
- A rodada 2 (revisores reexaminando a versão corrigida) **ainda não foi executada**.
- Não houve pesquisa externa de comentários/incidentes nesta etapa; as recomendações seguem OWASP (ASVS, Password Storage e Authentication Cheat Sheets), NIST SP 800-63B e RFC 6238, aplicadas a partir do conhecimento do modelo, sem citações inventadas.
