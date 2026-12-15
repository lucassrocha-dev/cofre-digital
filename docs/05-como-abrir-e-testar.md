# Como abrir e testar o Cofre Digital

Guia passo a passo para rodar o sistema numa máquina Windows (PowerShell) e conferir, por conta própria,
que cada parte funciona. Leva uns 10 minutos.

## 0. Pré-requisitos

| O quê | Como conferir | Observação |
|---|---|---|
| Node.js 24 ou mais novo | `node --version` | testado no 24 e no 26 |
| Git | `git --version` | só para baixar o código |
| Navegador | — | Chrome, Edge ou Firefox |

## 1. Baixar e instalar

```powershell
git clone https://github.com/lucassrocha-dev/cofre-digital.git
cd cofre-digital
npm ci
```

`npm ci` instala exatamente as versões travadas no `package-lock.json`.

## 2. Testes automáticos (sem configurar nada)

```powershell
npm test
```
Roda **97 testes** (unidade, integração, segurança, servidor HTTPS real e scripts) em banco temporário.
Resultado esperado no final: `pass 97`, `fail 0`.

```powershell
npm run smoke
```
Sobe o **servidor de verdade** num processo separado, com chaves e banco descartáveis, e faz 45 verificações
de ponta a ponta: contas, login, envio e download, bloqueio de arquivos perigosos, compartilhamento, MFA,
administração, sessão web, backup, restauração e troca de chaves. Resultado esperado:
`45 de 45 verificações passaram.` (não toca nos seus dados; usa a porta 3461 — se estiver ocupada:
`$env:SMOKE_PORT=3470; npm run smoke`).

```powershell
npm audit
```
Procura vulnerabilidades conhecidas nas dependências. Esperado: `found 0 vulnerabilities`.

## 3. Configurar suas chaves

Gere **três** chaves, uma por vez (cada execução imprime uma diferente):
```powershell
npm run gen-key
```

Crie um arquivo `keys.env` na pasta do projeto com o conteúdo abaixo, colando as chaves
(**inclusive o `=` do final** — ele faz parte da chave):
```
NODE_ENV=development
HOST=127.0.0.1
PORT=3000
COFRE_KEYS=k1:CHAVE_1
COFRE_ACTIVE_KEY=k1
AUDIT_HMAC_KEY=CHAVE_2
BACKUP_KEY=CHAVE_3
```
- Qualquer arquivo `*.env` é ignorado pelo Git: suas chaves não vão para o GitHub.
- **Guarde o `keys.env` com cuidado.** Sem a `CHAVE_1`, os arquivos guardados não podem ser abertos por ninguém.

## 4. Subir o servidor

```powershell
node --env-file=keys.env src/server.js
```
Deixe essa janela aberta. Para desligar: `Ctrl+C`. Os dados ficam na pasta `data\`.

## 5. Testar pela interface (navegador)

Abra **http://127.0.0.1:3000/**.

| Passo | O que fazer | O que deve acontecer |
|---|---|---|
| 1 | Aba **Criar conta**: e-mail + senha de 12+ caracteres | "Pronto. Agora entre com seu e-mail e senha." |
| 2 | Tente uma senha curta | aparece a lista do que falta na senha |
| 3 | **Entrar** com a conta criada | tela "Meus arquivos" |
| 4 | **Escolher arquivo** (ou arrastar) um `.pdf`, `.png`, `.jpg` ou `.txt` | aparece na lista: "guardado com segurança" |
| 5 | Renomeie um `.exe` para `.pdf` e tente enviar | recusado: o tipo real do arquivo é conferido |
| 6 | **Baixar** | o arquivo volta idêntico ao original |
| 7 | **Excluir** | pede confirmação e some da lista |
| 8 | **Sair** e erre a senha 5 vezes | a conta fica bloqueada 15 min para esse computador |

Teste de segurança extra: com a tela de arquivos aberta, aperte `F12` → Console e digite `document.cookie`.
O resultado é `""` — a sessão existe, mas o JavaScript da página não consegue lê-la (cookie `HttpOnly`).

## 6. Testar pela API (PowerShell)

Abra **outra** janela do PowerShell (o servidor continua rodando na primeira).
Use `curl.exe` (com `.exe`): no PowerShell, `curl` sozinho é outro comando.

```powershell
$api = "http://127.0.0.1:3000/api/v1"
Invoke-RestMethod "$api/auth/register" -Method Post -ContentType application/json -Body '{"email":"teste@exemplo.com","password":"uma frase longa e sua"}'
$T = (Invoke-RestMethod "$api/auth/login" -Method Post -ContentType application/json -Body '{"email":"teste@exemplo.com","password":"uma frase longa e sua"}').token
```

```powershell
"meu documento" | Out-File -Encoding utf8 nota.txt
curl.exe -X POST "$api/files" -H "authorization: Bearer $T" -H "content-type: application/octet-stream" -H "x-file-name: nota.txt" --data-binary "@nota.txt"
curl.exe "$api/files" -H "authorization: Bearer $T"
```

Baixar (troque `ID` pelo `id` da resposta do envio):
```powershell
curl.exe "$api/files/ID/content" -H "authorization: Bearer $T" -o baixado.txt
```

Sem token, a API recusa:
```powershell
curl.exe -i "$api/files"
```
→ `HTTP/1.1 401`.

Lista completa de rotas: [01-arquitetura.md](01-arquitetura.md#inventário-de-endpoints).

## 7. Testar a operação (backup, restauração, troca de chave)

Com o servidor **desligado**:

```powershell
node --env-file=keys.env scripts/backup.mjs
```
Cria `backups\cofre-<data>.db.enc` (criptografado com a `BACKUP_KEY`) e já testa se ele restaura.

```powershell
$env:CONFIRM_RESTORE="yes"; node --env-file=keys.env scripts/restore.mjs backups\NOME_DO_ARQUIVO.db.enc; Remove-Item Env:CONFIRM_RESTORE
```
Restaura o backup (o banco anterior é preservado como `.pre-restore-<data>`) e encerra todas as sessões abertas.

Para promover sua conta a administrador (o painel `/admin` exige também MFA ativo):
```powershell
node --env-file=keys.env scripts/promote-admin.mjs seu@email.com
```

Troca de chave de criptografia, mudança de porta, HTTPS e recuperação de desastres:
[03-operacao.md](03-operacao.md).

## 8. Problemas comuns

| Mensagem | Causa | Solução |
|---|---|---|
| `.env: not found` / `keys.env: not found` | nome do arquivo diferente no comando | use `--env-file=` com o nome exato do arquivo |
| `Chave k1 deve ter exatamente 32 bytes` | chave copiada sem o `=` final ou incompleta | copie a linha inteira do `npm run gen-key` |
| `TRUST_PROXY deve listar IPs/CIDRs` | `TRUST_PROXY=true` | deixe vazio, ou liste o IP do proxy (ex.: `127.0.0.1`) |
| `EADDRINUSE` | porta 3000 ocupada | mude `PORT=` no `keys.env` |
| Login aceito mas volta para a tela de entrada | `NODE_ENV=production` acessado por `http://` (o cookie exige HTTPS) | use `NODE_ENV=development` localmente |
| `Muitas requisições` | limite de tentativas por minuto | aguarde o tempo indicado |
