# Operação: HTTPS, segredos, monitoramento, backup e recuperação de desastre

## 1. Primeira instalação
```powershell
npm ci                      # instala exatamente o que está no package-lock.json
npm run gen-key             # rode 3x: COFRE_KEYS, AUDIT_HMAC_KEY e BACKUP_KEY (chaves DIFERENTES)
npm run migrate -- up
npm start
```
No Windows, restrinja as pastas de dados à conta do serviço (o `mode 0o600` do Node não tem efeito em NTFS). Exemplo, com a conta trocada pela do serviço:
```powershell
icacls data /inheritance:r /grant:r "$env:USERNAME:(OI)(CI)F"
icacls backups /inheritance:r /grant:r "$env:USERNAME:(OI)(CI)F"
```
Os segredos vêm **somente** do ambiente (ou de um gerenciador de secrets que injete variáveis). `.env`, `*.key` e `*.pem` estão no `.gitignore`. Guarde `BACKUP_KEY` **fora** do servidor: quem perde essa chave perde os backups.

## 2. HTTPS / TLS
Opção A (recomendada): proxy reverso com certificado automático e renovação (ex.: Caddy), app escutando só em `127.0.0.1`:
```
cofre.exemplo.com.br {
    reverse_proxy 127.0.0.1:3000
}
```
Caddy redireciona HTTP→HTTPS, usa TLS 1.2/1.3 e renova o certificado sozinho. Defina `TRUST_PROXY` com o **IP/CIDR do proxy** (ex.: `TRUST_PROXY=127.0.0.1`). `true` e números de saltos são recusados, porque permitiriam forjar `X-Forwarded-For` e driblar o rate limit. Há teste cobrindo isso.

Opção B: TLS nativo: `TLS_CERT_FILE` e `TLS_KEY_FILE`. O servidor usa `minVersion: TLSv1.2`. A renovação do certificado fica por conta do operador (ex.: certbot + reinício).

O servidor **se recusa a iniciar** com `NODE_ENV=production` se estiver exposto (`HOST` ≠ 127.0.0.1) sem TLS e sem proxy confiável.

Verificação após o deploy (precisa de rede, não executada aqui):
`curl -sI https://cofre.exemplo.com.br/healthz` deve mostrar `strict-transport-security`. Também vale rodar `testssl.sh` ou o SSL Labs no domínio.

## 3. Rotação de chaves
1. `npm run gen-key` gera a nova chave, que entra no final de `COFRE_KEYS` (ex.: `k1:...,k2:...`), com `COFRE_ACTIVE_KEY=k2`.
2. Reinicie a aplicação: novos dados já saem cifrados com a k2.
3. `npm run rotate-keys` re-embrulha as DEKs dos arquivos e re-sela os segredos TOTP.
4. Faça um backup novo e remova `k1` de `COFRE_KEYS`.
Coberto pelo teste `rotação de chaves` em `test/ops.test.js`.

## 4. Monitoramento
| Sinal | Tipo | Onde |
|---|---|---|
| Disponibilidade | health check | `GET /healthz` (processo vivo), `GET /readyz` (banco acessível + migrations em dia) |
| Taxa de requisições e erros por rota/status | métrica | `GET /metrics` → `http_requests_total` |
| Latência | métrica | `http_request_duration_seconds` (histograma) |
| Ataques de login | métrica | `auth_login_failures_5m` |
| Memória | métrica | `process_resident_memory_bytes` |
| Eventos de segurança | log de auditoria | `GET /api/v1/admin/audit`; integridade em `/audit/verify` |
| Requisições | log estruturado (JSON/pino) | stdout, com `reqId` para correlação; `X-Request-Id` volta ao cliente |

Alertas sugeridos para o Prometheus/Alertmanager:
- `/readyz` ≠ 200 por mais de 1 min.
- Taxa de 5xx acima de 1% em 5 min.
- `auth_login_failures_5m` acima de 50.
- p95 de latência acima de 1 s.
- `/audit/verify` com `ok:false` em qualquer momento.

**Traces distribuídos:** não se aplicam (há um único serviço). O `reqId` cumpre o papel de correlação.

## 5. Backup
```powershell
$env:BACKUP_KEY="..."; npm run backup
```
O script cria `backups/cofre-<data>.db.enc` (AES-256-GCM) e um manifesto com SHA-256. **Logo em seguida ele testa a restauração**: decifra, confere o checksum, roda `integrity_check` e `foreign_key_check`. Retenção padrão: 14 cópias (`BACKUP_RETENTION`, inteiro ≥ 1; valores inválidos abortam sem apagar nada).

Agendamento sugerido: Agendador de Tarefas do Windows ou cron, a cada 1 h. Copie os arquivos `.db.enc` para um armazenamento **fora** da máquina, com versionamento ou imutabilidade (proteção contra ransomware). Os arquivos já estão cifrados, então o destino não precisa ser confiável para confidencialidade.

## 6. Plano de recuperação de desastre
| Objetivo | Meta | Como é atingido |
|---|---|---|
| **RPO** (perda máxima de dados) | 1 hora | backup cifrado de hora em hora + cópia externa |
| **RTO** (tempo para voltar) | 30 minutos | restauração por script testado (medida local: < 1 s para banco pequeno, ver teste) |

Procedimento (banco corrompido ou perdido):
1. Pare a aplicação.
2. Escolha o backup mais recente que passa em `verifyBackup`.
3. Rode a restauração:
   ```powershell
   $env:BACKUP_KEY="..."; $env:CONFIRM_RESTORE="yes"; npm run restore -- backups\cofre-<data>.db.enc
   ```
   O banco anterior é preservado como `.pre-restore-<data>`. A restauração **invalida todas as sessões**, impede a reutilização de códigos TOTP e reposiciona a âncora de auditoria. Arquivos apagados depois do backup **voltam**: registre-os no incidente.
4. `npm start` e confira `GET /readyz`.
5. Verifique a cadeia de auditoria em `GET /api/v1/admin/audit/verify`.
6. Registre o incidente: horário, causa e dados perdidos entre o backup e a falha.

Perda da máquina inteira: provisione um servidor novo, faça `git clone` + `npm ci`, injete os segredos a partir do cofre de segredos e siga os passos 2 a 5.

Comprometimento de chave: gere uma chave nova, rotacione (seção 3), revogue todas as sessões (`UPDATE sessions SET revoked=1`) e exija troca de senha.

**Simulação:** o teste `backup: cifrado, restauração comprovada...` (`test/ops.test.js`) simula a perda total do banco e verifica que usuário, senha e conteúdo do arquivo voltam idênticos. Faça um ensaio manual trimestral em uma máquina limpa.

## 7. Comunicação de incidentes (LGPD)
Incidente com dados pessoais: avalie o risco e, se houver risco ou dano relevante aos titulares, comunique a ANPD e os titulares (art. 48 da LGPD; Resolução CD/ANPD nº 15/2024). A trilha de auditoria (`/admin/audit`) ajuda a reconstruir quem acessou o quê.
