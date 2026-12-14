# Cofre Digital

API para guardar documentos pessoais **criptografados**, com login forte (Argon2id + autenticador TOTP), compartilhamento só-leitura e trilha de auditoria à prova de adulteração.

- Requisitos: Node.js ≥ 24 (testado no 26).
- Como rodar, configurar HTTPS, fazer backup e recuperar desastres: [docs/03-operacao.md](docs/03-operacao.md)
- Arquitetura e endpoints: [docs/01-arquitetura.md](docs/01-arquitetura.md)
- Ameaças e riscos: [docs/02-modelo-ameacas.md](docs/02-modelo-ameacas.md)
- Estado de cada fase de segurança e evidências: [docs/04-relatorio-fases.md](docs/04-relatorio-fases.md)

```powershell
npm ci
npm test
```

## Interface web
Com o servidor rodando (`node --env-file=keys.env src/server.js`), abra **http://127.0.0.1:3000/** no navegador:
criar conta, entrar (com código do autenticador, se ativado), guardar, baixar e excluir arquivos.
A sessão da interface fica num cookie `HttpOnly` + `SameSite=Strict` que o JavaScript da página não consegue ler.

## Exemplo rápido pela API (PowerShell)
```powershell
$api = "http://127.0.0.1:3000/api/v1"
Invoke-RestMethod "$api/auth/register" -Method Post -ContentType application/json -Body '{"email":"voce@exemplo.com","password":"uma frase longa e sua"}'
$t = (Invoke-RestMethod "$api/auth/login" -Method Post -ContentType application/json -Body '{"email":"voce@exemplo.com","password":"uma frase longa e sua"}').token
Invoke-RestMethod "$api/files" -Method Post -Headers @{Authorization="Bearer $t"; "X-File-Name"="nota.txt"} -ContentType application/octet-stream -InFile .\nota.txt
```
