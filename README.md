# Cofre Digital

[![CI](https://github.com/lucassrocha-dev/cofre-digital/actions/workflows/ci.yml/badge.svg)](https://github.com/lucassrocha-dev/cofre-digital/actions/workflows/ci.yml)
![Node](https://img.shields.io/badge/node-%E2%89%A524-5a7a71)
![Licença](https://img.shields.io/badge/licen%C3%A7a-MIT-6f8fa8)

Cofre pessoal de documentos com **criptografia em repouso**, **login com segundo fator (TOTP)**,
compartilhamento só-leitura e **trilha de auditoria à prova de adulteração**, com API REST e interface web.
É um projeto de estudo de segurança aplicada: cada controle tem um teste que tenta quebrá-lo.

<p align="center">
  <img src="docs/img/login.jpg" alt="Tela de entrada do Cofre Digital" width="49%">
  <img src="docs/img/arquivos.jpg" alt="Lista de arquivos guardados" width="49%">
</p>

## Destaques

| Área | O que foi feito |
|---|---|
| Criptografia | AES-256-GCM por arquivo com *envelope encryption* (chave de dados por arquivo, protegida por chave-mestra); rotação de chaves sem perder dados; nenhum algoritmo próprio |
| Senhas | Argon2id (parâmetros OWASP), política NIST 800-63B, tempo de resposta igual para e-mail existente ou não |
| Segundo fator | TOTP (RFC 6238) com proteção contra reuso do código e 10 códigos de recuperação |
| Sessões | token opaco (só o hash fica no banco), expiração por inatividade e absoluta, revogação imediata ao trocar senha ou MFA |
| Força bruta | limite por IP + bloqueio atômico por conta/IP, sem permitir que um atacante tranque a conta da vítima |
| Arquivos | tipo real conferido pelo conteúdo (um `.exe` renomeado para `.pdf` é recusado), cotas por usuário, download como anexo em sandbox |
| Interface web | HTML/JS puros, sem dependências; sessão em cookie `HttpOnly` + `SameSite=Strict`; proteção CSRF; CSP sem nada inline |
| Auditoria | log encadeado por HMAC, imutável no banco (triggers), com âncora externa que detecta truncamento |
| Operação | backup criptografado com verificação automática, restauração que revoga sessões, migrações versionadas com checksum |
| Endurecimento | HSTS, CSP, X-Frame-Options, CORS por lista exata, recusa de subir em produção sem HTTPS |

## Como foi verificado

- **97 testes automatizados** (`npm test`): unidade, integração, segurança, servidor HTTPS real e scripts — cobertura de ~98% das linhas.
- **45 verificações ponta a ponta** contra o servidor real (`npm run smoke`).
- **Testes de mutação**: controles de segurança foram sabotados de propósito, um de cada vez, para provar que os testes percebem (16 de 16 detectados).
- **Revisão adversarial**: revisores independentes atacaram o código em duas rodadas; todos os achados confirmados foram corrigidos e viraram testes de regressão ([relatório](docs/04-relatorio-fases.md)).
- **Dependências**: 5 diretas, versões travadas, `npm audit` sem vulnerabilidades, SBOM CycloneDX em [docs/evidencias](docs/evidencias).

## Rodar em 1 minuto

Requisitos: Node.js 24 ou mais novo.

```powershell
git clone https://github.com/lucassrocha-dev/cofre-digital.git
cd cofre-digital
npm ci
npm test
npm run smoke
```

Para usar de verdade (gerar chaves, subir o servidor, abrir a interface em `http://127.0.0.1:3000/`,
testar pela API, backup e restauração): **[docs/05-como-abrir-e-testar.md](docs/05-como-abrir-e-testar.md)**.

## Stack

- **Node.js 24+** com módulos nativos: `node:sqlite`, `node:crypto`, `node:test`
- **Fastify 5** (+ `@fastify/rate-limit`, `@fastify/cors`)
- **@node-rs/argon2** (hash de senha) e **otpauth** (TOTP)
- Interface: HTML, CSS e JavaScript sem framework

## Documentação

| Documento | Conteúdo |
|---|---|
| [01 — Arquitetura](docs/01-arquitetura.md) | componentes, fluxo dos dados sensíveis, decisões, rotas da API |
| [02 — Modelo de ameaças](docs/02-modelo-ameacas.md) | STRIDE (T1–T22), probabilidade × impacto, riscos residuais |
| [03 — Operação](docs/03-operacao.md) | instalação, HTTPS, troca de chaves, monitoramento, backup, recuperação de desastres (RTO/RPO), LGPD |
| [04 — Relatório de fases](docs/04-relatorio-fases.md) | estado de cada controle, achados das revisões e evidências |
| [05 — Como abrir e testar](docs/05-como-abrir-e-testar.md) | passo a passo para rodar e verificar tudo |

## Estrutura

```
src/            servidor: app, config, criptografia, banco, rotas (auth, files, admin, health, web)
public/         interface web (index.html, app.js, app.css)
migrations/     SQL versionado (up/down)
scripts/        operação: chaves, backup, restauração, rotação, admin, varredura ponta a ponta
test/           97 testes (node:test)
docs/           documentação e evidências
```

## Estado do projeto

Pronto para **homologação**, não para produção. Antes de produção faltam itens que dependem do ambiente de
destino: certificado HTTPS público, cópia de backup fora do servidor, alertas de monitoramento e cofre de
chaves (hoje as chaves vêm de variáveis de ambiente). Também são limites conhecidos: processo único (SQLite)
e ausência de antivírus nos envios. Detalhes em [docs/04-relatorio-fases.md](docs/04-relatorio-fases.md).
Nenhum sistema é 100% seguro; este documenta o que protege e o que não protege.

## Segurança

Encontrou uma falha? Veja [SECURITY.md](SECURITY.md).

## Licença

[MIT](LICENSE).
