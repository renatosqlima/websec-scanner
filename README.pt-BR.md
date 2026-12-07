# websec-scanner

[English](README.md) · **Português**

Plataforma gratuita (projeto de estudo) que testa a segurança de aplicações web. Você informa a URL e recebe uma **nota de A a F** e um **relatório em inglês ou português** com o que está errado, por que importa e como corrigir, na tela e em PDF.

Pensada para devs, freelancers, agências e pequenas empresas sem equipe de segurança. Os achados seguem as categorias do **OWASP Top 10:2025**.

## O que ele verifica

| Tipo | Quem pode rodar | O que testa |
|---|---|---|
| **Passivo** | qualquer pessoa, em qualquer site público (com limite de uso) | HTTPS e certificado (testssl.sh), cabeçalhos de segurança, cookies, SPF/DMARC/DKIM, CAA e DNSSEC, bibliotecas JS vulneráveis (retire.js), chaves e tokens expostos no código da página, scripts sem SRI e conteúdo misto, security.txt, detecção de WAF/CDN, subdomínios do Certificate Transparency e subdomain takeover, lista de bloqueio do Google (Safe Browsing), desempenho e acessibilidade (Lighthouse, fora da nota) |
| **Ativo** | só com login, em domínio **verificado** | tudo do passivo + Nuclei (CVEs, painéis e arquivos expostos), OWASP ZAP (injeção, XSS e outros, inclusive os endpoints do OpenAPI/Swagger do site), CORS mal configurado e transferência de zona DNS (AXFR) |
| **Ativo autenticado** | o mesmo, com duas contas de teste | página de um usuário lida sem login ou por outro usuário (IDOR), falhas no JWT do login (`alg: none`, segredo fraco, validade longa) e ZAP logado |

Também tem: histórico de scans, comparação com o scan anterior (achados novos, corrigidos e persistentes), gráfico de evolução da nota, monitoramento semanal e progresso em tempo real.

### Como a nota é calculada

A pontuação começa em 100 e cada tipo de problema desconta uma vez: crítico −40, alto −15, médio −5, baixo −1 e informativo 0. A nota é **A** a partir de 90, **B** a partir de 80, **C** a partir de 70, **D** a partir de 60 e **F** abaixo disso.

## Segurança da própria ferramenta

Esta ferramenta manda tráfego para sites de terceiros, então ela tem travas:

- **Scan ativo só em domínio verificado.** O dono prova a posse com um registro DNS TXT em `_websec-verify.<host>` ou com o arquivo `https://<host>/.well-known/websec-verify.txt`. A prova é conferida de novo pelo worker logo antes de cada scan.
- **Proteção contra SSRF.** O scan nunca alcança endereços internos (loopback, redes privadas, metadados da nuvem etc.) e só usa as portas 80 e 443. Isso vale em cada redirecionamento e também contra DNS rebinding.
- **Intensidade controlada.** Um scan por worker e 30 minutos no máximo por scan. As ferramentas rodam com limite de requisições e nenhum teste de DoS ou intrusivo.
- **Credenciais de teste nunca são guardadas.** No scan autenticado, elas viajam cifradas (AES-256-GCM) só até o worker.

As regras completas estão no [CLAUDE.md](CLAUDE.md).

## Arquitetura

```
React (Nginx) ──/api──▶ Spring Boot [api] ──▶ PostgreSQL
                              │ fila scan.requested
                              ▼
                          RabbitMQ
                              │
                              ▼
                     Spring Boot [worker] ──▶ Nuclei · testssl.sh · retire.js · OWASP ZAP
```

- **Backend:** Java 25 e Spring Boot 4 (um só app com os perfis `api` e `worker`), PostgreSQL, Flyway, RabbitMQ e Spring Security (login com GitHub ou Google).
- **Frontend:** React, TypeScript, Vite, Tailwind, shadcn/ui, TanStack Query e Recharts.
- **Infra:** Docker Compose e Nginx (HTTPS com Let's Encrypt no deploy).

## Como rodar

### Pré-requisitos

- Docker com Docker Compose
- Para desenvolver: Java 25 e Node.js 24 (versão em `frontend/.nvmrc`)

### 1. Configurar

```bash
cp .env.example .env
```

Troque pelo menos as senhas `change-me` (gere com `openssl rand -base64 32`). O resto é opcional:

| Variável | Para que serve | Sem ela |
|---|---|---|
| `GITHUB_CLIENT_ID` / `_SECRET` | login com GitHub | o botão não aparece |
| `GOOGLE_CLIENT_ID` / `_SECRET` | login com Google | o botão não aparece |
| `SAFE_BROWSING_API_KEY` | módulo Safe Browsing | o módulo não roda |
| `PAGESPEED_API_KEY` | módulo Lighthouse | o módulo não roda |
| `CERTSPOTTER_API_KEY` | busca de subdomínios (Certificate Transparency) | cota grátis menor: só os 100 certificados mais recentes são lidos |
| `SCAN_CREDENTIALS_KEY` | scan autenticado | o scan autenticado fica desligado |
| `TURNSTILE_SITE_KEY` / `_SECRET_KEY` | anti-robô nos scans anônimos | o `.env.example` traz as chaves de **teste** da Cloudflare, que não servem para produção |

Sem login configurado, o app funciona só com scans passivos anônimos. As URLs de callback do OAuth estão comentadas no `.env.example`.

### 2. Subir tudo com Docker

```bash
docker compose up --build
```

Abra <http://localhost>.

### 3. Desenvolvimento local

```bash
# dependências
docker compose up -d postgres rabbitmq zap

# backend (api + worker no mesmo processo), porta 8080
cd backend
./mvnw spring-boot:run -Dspring-boot.run.profiles=api,worker

# frontend, em outro terminal: http://localhost:5173
cd frontend
npm install
npm run dev
```

Fora do Docker, o testssl.sh e o retire.js podem não estar instalados. Nesse caso, desligue os módulos com `scanner.modules.tls.enabled=false` e `scanner.modules.js-libs.enabled=false`, ou aponte `scanner.tools.testssl` e `scanner.tools.retire` para os executáveis.

### Primeiro scan

1. Cole a URL na página inicial e rode um **scan passivo**.
2. Para o **scan ativo**: entre com GitHub ou Google, cadastre o site em **Meus sites** e publique o token por DNS TXT ou pelo arquivo `.well-known`. Depois de verificar, clique em **Rodar scan ativo**.
3. Para o **scan autenticado**: no cartão do site verificado, abra "Scan ativo autenticado" e informe duas contas **de teste** (nunca contas reais).

## Testes

```bash
cd backend && ./mvnw verify            # testes do backend (Testcontainers: precisa do Docker)
cd frontend && npm run lint && npm test

# alvo vulnerável para testes manuais: Juice Shop em http://localhost:3000
docker compose -f docker-compose.test.yml up -d

# scan ativo completo contra o Juice Shop com as ferramentas reais (~15 min)
docker compose -f docker-compose.test.yml --profile it up --build --exit-code-from backend-it
```

Depois de mudar a API, rode `npm run generate:api` no frontend para regenerar o cliente.

## Deploy em uma VPS

1. Aponte o DNS do domínio para a VPS e defina `SITE_DOMAIN=<seu-domínio>` no `.env`.
2. Instale o bloqueio dos metadados da nuvem: `sudo infra/firewall/block-metadata.sh apply`. Para valer a cada boot, use o `websec-block-metadata.service` da mesma pasta.
3. Suba a pilha:
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
   ```
4. Peça o primeiro certificado com o comando `certbot certonly --webroot` descrito no `docker-compose.prod.yml`. As renovações são automáticas.

Uma VPS de 4 GB aguenta o modo "tudo em um". Com 8 GB, dá para separar a api e o worker em containers diferentes. Só o Nginx (portas 80 e 443) fica exposto à internet.

## Estrutura

```
backend/    Spring Boot (pacotes por funcionalidade: scan, scanner, target, auth, report...)
frontend/   React (src/features por funcionalidade; src/api é gerado, não editar)
infra/      Nginx e firewall
CLAUDE.md   especificação completa, regras de segurança e roadmap
```

## Aviso

Use o scan ativo **somente em sites seus ou com autorização por escrito**. Testar sistemas de terceiros sem permissão pode ser crime. O projeto não tem fins comerciais, e a API do Safe Browsing só pode ser usada assim. Para uso comercial, ela teria de ser trocada pela Web Risk API.
