# CLAUDE.md — websec-scanner

> Nome provisório. Plataforma gratuita (projeto de estudo) que testa a segurança de aplicações web e gera um relatório (inglês por padrão, português opcional) com o que precisa ser corrigido.

## Visão geral

O usuário informa a URL da aplicação. A plataforma roda uma série de verificações (módulos), junta os resultados num formato único de achado, calcula uma nota de A a F e mostra um relatório (tela + PDF, em inglês ou português) com explicação e correção para cada problema.

- Projeto sem cobrança: nada de planos, pagamentos ou billing.
- Público: devs, freelancers, pequenas empresas e agências.
- Textos para o usuário (UI, relatórios, catálogo de achados, erros da API) em **inglês por padrão**, com **pt-BR** como opção (seletor EN | PT no cabeçalho). Todo texto novo entra nos dois idiomas. Código, nomes de classes, variáveis e commits em **inglês**. Este arquivo continua em português.
- **Idiomas:** o frontend guarda a escolha em `localStorage` (`websec-locale`, padrão `en`; `src/i18n`: `en.ts`, `pt-BR.ts` tipado pelo `en`, `useT()`) e manda `Accept-Language` em toda chamada; o link do PDF leva `?lang=`. No backend, o `WebLocaleResolver` (`i18n/`) usa `?lang=`, depois o `Accept-Language`, e cai no inglês; qualquer `pt*` vira pt-BR. Erros da API e mensagens de validação vêm do `messages.properties` (inglês) e `messages_pt_BR.properties` pelo `I18n` (sem aspas retas em mensagens com argumentos: use ’). Erros de módulo são gravados como código (`I18n.code(key, args)`, resolvidos na leitura por `I18n.stored`), para cada leitor ver no seu idioma; textos antigos em pt continuam aparecendo como estão. O catálogo base `findings/<checkId>.yml` está em pt-BR e o `findings/en/<checkId>.yml` traz título, descrição, impacto e as correções em prosa em inglês (o app não sobe se faltar um). Evidências (o que veio do alvo e das ferramentas) não são traduzidas.
- Referência de categorias: **OWASP Top 10:2025** (`A01:2025` ... `A10:2025`).

## Regras de segurança (não negociáveis)

Esta ferramenta envia tráfego para sites de terceiros. Estas regras valem para todo o código, sempre. Nunca enfraqueça uma delas para "fazer um teste passar". Em dúvida entre uma funcionalidade e estas regras, as regras vencem: pergunte antes.

1. **Scan ativo só em domínio verificado.** Scans `ACTIVE` exigem que o usuário prove ser dono do host, por registro DNS TXT em `_websec-verify.<host>` ou pelo arquivo `https://<host>/.well-known/websec-verify.txt`, contendo o token gerado para ele. A verificação vale para o host exato (`www.exemplo.com` ≠ `exemplo.com`) e é checada de novo no worker imediatamente antes de cada scan ativo. Scans `PASSIVE` (só o que um navegador comum buscaria) podem rodar em qualquer URL pública, com limite de uso.
2. **Proteção contra SSRF.** Todo alvo passa pelo `TargetGuard` na API **e** no worker:
   - aceitar só `http`/`https` nas portas 80/443;
   - resolver o DNS e rejeitar se *qualquer* IP for loopback, privado (`10/8`, `172.16/12`, `192.168/16`), link-local (`169.254/16`, inclui metadados de nuvem), CGNAT (`100.64/10`), multicast, `0.0.0.0`, faixas de documentação e reservadas, ou equivalentes IPv6 (`::1`, `fc00::/7`, `fe80::/10`, Teredo, NAT64 e 6to4 apontando para essas faixas);
   - revalidar a cada redirecionamento (requisições HTTP aos alvos só pelo `GuardedHttpClient`, que não segue redirects sozinho);
   - recusar IPs literais (inclusive formas como `2130706433` e `0x7f.0.0.1`) e nomes sem ponto (`localhost`, `intranet`);
   - DNS rebinding: o `HttpClient` do JDK resolve o DNS de novo ao conectar, então a JVM usa o `GuardedInetAddressResolverProvider` (instalado por `META-INF/services`; o `ResolverGuardCheck` impede o app de subir sem ele), que recusa todo nome com ponto que resolva para endereço bloqueado. Nomes sem ponto (`postgres`, `rabbitmq`, `zap`, `localhost`) e os de `SCANNER_INTERNAL_HOSTS` passam. O `TargetGuard` resolve sem esse filtro (`DnsHostResolver`), para responder `BLOCKED_ADDRESS`. Isso cobre só o tráfego da JVM: Nuclei (`-restrict-local-network-access`), testssl.sh (`--ip`) e o ZAP (container próprio) têm suas próprias barreiras;
   - o container do ZAP fica numa rede Docker separada (`scan-net`), sem acesso a Postgres e RabbitMQ.
   - na VPS, o `infra/firewall/block-metadata.sh apply` (com o `websec-block-metadata.service` para valer a cada boot) põe na cadeia `DOCKER-USER` do iptables um DROP para `169.254.0.0/16` (e `fd00:ec2::254` e `fe80::/10` no ip6tables), para nenhum container, inclusive o navegador do ZAP, alcançar os metadados da nuvem.
   - Única exceção: no perfil `test`, a propriedade `scanner.test-allowlist` libera o host do alvo de testes (Juice Shop). Nunca habilitar fora dos testes.
3. **Processos externos** só pelo `ProcessRunner`: `ProcessBuilder` com lista de argumentos (nunca `sh -c` nem concatenação de strings), alvo já normalizado pelo `TargetGuard`, timeout obrigatório com `destroyForcibly()` na árvore de processos, limite de tamanho da saída, ambiente limpo (o processo não herda os segredos do app) e diretório temporário por scan (`ScanWorkspace`), apagado ao final.
4. **Intensidade controlada.** Um scan por worker (`prefetch = 1`), timeout global de 30 min por scan, rate limit nas ferramentas (Nuclei `-rate-limit`, poucas threads no ZAP), nenhum template de DoS ou intrusivo do Nuclei, política de scan ativo do ZAP conservadora e spider restrito ao host do alvo.
5. **Isolamento entre usuários.** Toda consulta a `Target`, `Scan` e `Finding` filtra pelo dono autenticado. Scans anônimos só são acessíveis pelo ID (UUID aleatório) e expiram em 7 dias. Todo endpoint novo precisa de teste provando que o usuário A não acessa dados do usuário B.
6. **Sessão e CSRF.** Login OAuth2 no Spring Security com cookie de sessão `HttpOnly`, `Secure` e `SameSite=Lax`. CSRF ativo com `CookieCsrfTokenRepository` (`csrf.spa()`); o frontend envia o header `X-XSRF-TOKEN`. Nunca guardar tokens em `localStorage`.
7. **Segredos** só por variável de ambiente. `.env` nunca vai para o git; manter `.env.example` com placeholders.
8. **Serviços internos fechados.** Postgres, RabbitMQ (inclusive o painel), API do ZAP e a porta 8080 do Spring nunca ficam expostos à internet; só o Nginx (80/443). A API do ZAP exige `ZAP_API_KEY`.
9. **Logs** sem tokens, cookies, headers de autorização ou corpo de respostas dos alvos. Evidência fica no banco, não no log.

## Stack

**Backend:** Java 25 · Spring Boot 4.x (última estável) · Maven (`./mvnw`)
- Spring Web, Spring Data JPA, PostgreSQL, Flyway
- Spring AMQP + RabbitMQ
- Spring Security (OAuth2 login com GitHub e Google)
- springdoc-openapi (contrato da API, usado para gerar o cliente TS)
- Bucket4j (limite de uso) · Cloudflare Turnstile (anti-robô nos scans anônimos)
- dnsjava (verificação de domínio, SPF/DMARC/DKIM)
- cliente próprio da API JSON do ZAP (`ZapClient`)
- OpenHTMLtoPDF (`io.github.openhtmltopdf`) + Thymeleaf puro (**apenas** para o template do PDF, não para telas)
- Testes: JUnit 5, AssertJ, Testcontainers (Postgres, RabbitMQ)

**Ferramentas no worker:** Nuclei · testssl.sh · retire.js (Node) · OWASP ZAP (container próprio, modo daemon)

**Frontend:** Vite + React + TypeScript 6.0 (o typescript-eslint ainda não suporta o TS 7) · React Router · TanStack Query · Tailwind + shadcn/ui · Recharts · React Hook Form + Zod · orval (cliente gerado do OpenAPI) · Vitest + Testing Library · ESLint + Prettier

**Infra:** Docker Compose · Nginx (serve o React e faz proxy de `/api`) · OWASP Juice Shop como alvo vulnerável para testes

## Arquitetura

```
React (Nginx) ──/api──▶ Spring [perfil api] ──▶ PostgreSQL
                              │ publica ScanRequestedMessage(scanId)
                              ▼
                     RabbitMQ: scan.requested  (+ scan.requested.dlq)
                              │ prefetch=1, ack manual
                              ▼
                     Spring [perfil worker] ──▶ ScannerModules ──▶ Nuclei / testssl.sh / retire.js / ZAP
                              │ salva achados + nota
                              ▼
                          PostgreSQL ◀── React consulta o status (SSE + polling de reserva)
                     RabbitMQ: scan.progress (fanout) ──▶ api ──SSE──▶ React
```

**Fluxo de um scan**
1. `POST /api/scans` → `TargetGuard` valida o alvo → checa limite de uso e, se for ativo, a verificação do domínio → cria `Scan` com status `PENDING` → publica só o `scanId` na fila.
2. O worker consome a mensagem. Se o scan não estiver `PENDING`, ignora (idempotência). Senão, muda para `RUNNING` e roda os módulos compatíveis com o tipo do scan. Se um módulo falhar, o erro é registrado em `moduleErrors` e os outros seguem.
3. Os achados são deduplicados por `fingerprint`, a nota é calculada, o status vira `COMPLETED` e a mensagem recebe ack.
   O orquestrador roda os módulos dentro do timeout global (`scanner.scan-timeout`, padrão 30 min): o módulo que estourar o tempo é interrompido (o `ProcessRunner` mata a árvore de processos e o `zap` para os scans no ZAP) e ele e os que não começaram ficam em `moduleErrors` com a mensagem de tempo limite; os achados dos outros valem.
4. Depois de 3 falhas, a mensagem vai para `scan.requested.dlq` e o scan fica `FAILED`. As tentativas ficam na coluna `scan.attempts`; uma falha faz `nack` com requeue, e um scan `RUNNING` só é retomado se a mensagem vier marcada como `redelivered` (senão é duplicata e recebe ack). Mensagens ilegíveis vão direto para a DLQ (`default-requeue-rejected: false`).

**API de scans:** com login, `POST /api/scans` cria o scan com dono e sem expiração, dispensa o Turnstile e conta o limite por conta (mesmos valores do limite por IP); `GET /api/scans` lista os 100 scans mais recentes do usuário (sem achados) e `GET /api/scans/{id}` devolve o scan do próprio usuário ou um anônimo não expirado. Scan de outro usuário → `404` (nunca `403`). Scan `ACTIVE` exige login (`403`, `reason: LOGIN_REQUIRED`, checado antes do limite de uso) e um `Target` verificado do próprio usuário com o host exato da URL (`403`, `reason: DOMAIN_NOT_VERIFIED`). No worker, o `ActiveScanAuthorizer` refaz a checagem pelo `DomainVerifier` logo antes de rodar os módulos: sem a prova, o scan fica `FAILED` com o erro em `moduleErrors.domain` e o alvo volta a não verificado (exceto se o site estiver só inacessível). Os módulos passivos também rodam no scan ativo. Na tela, o scan ativo é iniciado pelo botão "Rodar scan ativo" de um site verificado em Meus sites. O `ApiEndpointInventoryTest` lista todos os endpoints de `/api`: um endpoint novo só entra nele depois de ganhar o teste de isolamento (regra 5).

**Monitoramento semanal:** `PUT /api/targets/{id}/monitoring` com `{"type": "PASSIVE" | "ACTIVE"}` liga o scan semanal de um site verificado (não verificado → `409`; de outro usuário → `404`) e `{}` desliga. Ligar marca `nextScanAt` para agora. O `MonitoringScheduler` (perfil `api`, `scanner.monitoring.cron`, padrão a cada 5 min; `-` desliga) trava até 20 alvos vencidos com `FOR UPDATE SKIP LOCKED` (duas instâncias da API nunca pegam o mesmo) e, para cada um: site sem prova → desliga o monitoramento; scan do site ainda `PENDING`/`RUNNING` → tenta de novo em 1 h; host que o `TargetGuard` recusa agora → tenta amanhã; senão cria um scan do dono em `https://<host>/` com `scheduled = true` e marca o próximo para daqui a 7 dias. Scans agendados não contam no limite de uso (no máximo 20 sites por conta) e passam pela mesma fila; o worker ainda confere a prova antes de um scan ativo, e quando ela some (`markUnverified`) o monitoramento é desligado. Não há aviso por e-mail: o resultado aparece no histórico, com a comparação.

**Progresso em tempo real (SSE):** a cada módulo que começa ou termina, o worker publica um retrato completo (`ScanProgressMessage`: status e o estado de cada módulo) na exchange fanout `scan.progress` (não durável); publicar é best effort e nunca derruba um scan. Cada instância da API liga a ela uma fila temporária exclusiva (`ScanProgressHub`, ack automático por uma container factory própria, porque o worker usa ack manual) e guarda o último retrato de cada scan por 1 h. `GET /api/scans/{id}/events` (público como o `GET /api/scans/*`, mesmas regras de acesso, fora do contrato OpenAPI) abre um `SseEmitter` de 35 min que manda eventos `progress` e fecha quando o scan termina; um scan já terminado recebe um evento e fecha na hora. Limites: 10 streams por scan e 500 no total (`503`). Um comentário `ping` a cada 20 s mantém o Nginx (timeout de leitura de 60 s) com a conexão aberta, e o header `X-Accel-Buffering: no` impede o Nginx de segurar o stream.

**Comparação e evolução (Fase 4):** `GET /api/scans/{id}` de um scan `COMPLETED` com dono traz `comparison` com o scan `COMPLETED` anterior do mesmo dono, host exato, tipo e `authenticated` (módulos diferentes nunca se misturam); scans anônimos e o primeiro scan de um site vêm sem comparação. O `FindingDiff` compara por `fingerprint`: cada achado ganha `change` (`NEW` ou `PERSISTENT`) e os que sumiram vêm em `comparison.fixed` (`FIXED`). Um módulo que falhou em qualquer um dos dois scans fica em `skippedModules`: seus achados ficam sem `change` e os antigos não contam como corrigidos. A busca do anterior sempre filtra pelo dono (índice `idx_scan_owner_host_created`, V5). O gráfico de evolução (Recharts, `GradeHistoryChart`) usa o `GET /api/scans` e filtra no frontend pelo host e tipo; aparece junto da comparação, só quando existe um scan anterior.

**PDF:** `GET /api/scans/{id}/report.pdf` (público como o `GET /api/scans/*`, com as mesmas regras de acesso: outro usuário → `404`; scan que não terminou com sucesso → `409`). O `report/ReportPdfRenderer` preenche `templates/pdf/report.html` (Thymeleaf puro, sem view resolver do MVC), o jsoup gera o DOM e o OpenHTMLtoPDF monta o PDF com as fontes base do PDF (Helvetica/Courier, sem arquivos de fonte). Todo texto vindo do alvo entra por `th:text` (escapado) e o renderizador recusa qualquer recurso externo (`useExternalResourceAccessControl`), então um relatório nunca faz o servidor buscar uma URL. Datas no fuso `scanner.report.time-zone` (padrão `America/Sao_Paulo`); a evidência é cortada em 1.500 caracteres. O idioma vem de `?lang=` ou do `Accept-Language` (o frontend manda `?lang=` no link): `ReportLabels.ENGLISH` e `ReportLabels.PORTUGUESE` têm os nomes (iguais aos do `en.ts` e `pt-BR.ts` do frontend: mudou um, mude o outro), os textos fixos do template e o formato das datas; o nome do arquivo é `report-...` ou `relatorio-...`. Na tela, o botão "Baixar PDF" é um link simples para o endpoint.

**API do scan anônimo:** `POST /api/scans` responde `202` com o scan e o header `Location`; `GET /api/scans/{id}` só encontra scans sem dono e não expirados. O `ExpiredScanCleanup` (perfil `api`, de hora em hora, `scanner.cleanup.cron`) apaga em lotes os scans anônimos expirados que não estão `RUNNING`, e os achados vão junto (`ON DELETE CASCADE`). Alvo recusado → `422` com `reason`.

**Login (Fase 2):** `config/SecurityConfig` lista os endpoints públicos (`GET /api/config`, `/api/auth/providers`, `/api/me`, `POST /api/scans`, `GET /api/scans/*`, health, docs e o fluxo `/oauth2/**` e `/login/oauth2/**`); o resto de `/api/**` exige login e qualquer outro caminho é negado. Erros de segurança saem em `ProblemDetail` pt-BR (`401` sem login, `403` com CSRF inválido). Os provedores vêm de `GITHUB_CLIENT_ID/SECRET` e `GOOGLE_CLIENT_ID/SECRET`; provedor sem as duas chaves não aparece e, sem nenhum, o app sobe sem login (`OAuthClients`). No login, `LoginUserServices` grava ou atualiza o `AppUser` (tabela `app_user`, único por `provider` + `provider_id`: o `id` numérico do GitHub ou o `sub` do Google; o e-mail do Google só é guardado se verificado). `UserAccounts.current(authentication)` devolve o usuário de uma requisição. `GET /api/me` responde `204` sem login. O logout é `POST /api/auth/logout` (`204`). A sessão (cookie `WEBSEC_SESSION`, 8 h) fica na memória do processo: reiniciar a API desloga todo mundo, e duas instâncias da API precisariam de Spring Session. O Nginx e o Vite repassam `/oauth2` e `/login/oauth2` ao Spring; a URL de callback é `<origem>/login/oauth2/code/<github|google>`.

**Alvos e verificação de domínio:** `target/TargetController` (`/api/targets`, só com login). O host informado passa pelo `TargetGuard` e é guardado exato e minúsculo, com um token aleatório de 32 bytes (base64url). Máximo de 20 sites por conta. Dois usuários podem cadastrar o mesmo host, e cada um verifica o seu. O `DomainVerifier` aceita o TXT `websec-verify=<token>` em `_websec-verify.<host>` ou o arquivo `https://<host>/.well-known/websec-verify.txt` com o token numa linha, baixado pelo `GuardedHttpClient`; redirecionamento para outro host ou para http não vale. Falha → `422` com `reason`. Cada usuário tem até 20 verificações por hora e 60 por dia. O mesmo `DomainVerifier` será usado no worker antes de cada scan ativo (Fase 3). Toda consulta do `TargetRepository` recebe o `ownerId`; alvo de outro usuário → `404`.

**Limite de uso e anti-robô (scans anônimos):** o `ScanController` checa, nesta ordem, o limite por cliente (`ScanRateLimiter`, Bucket4j em memória num cache Caffeine limitado; padrão 10 por hora e 30 por dia, `SCAN_RATE_LIMIT_PER_HOUR`/`_PER_DAY`) e o token do Cloudflare Turnstile (`TurnstileGuard` → siteverify). O cliente é o IPv4 ou o /64 do IPv6. Limite estourado → `429` com `Retry-After`; token ausente ou recusado → `400` com `reason: TURNSTILE_FAILED`; Cloudflare fora do ar → `503` (falha fechada). O IP vem de `request.getRemoteAddr()` com `server.forward-headers-strategy: native`, e o Nginx sobrescreve o `X-Forwarded-For` com `$remote_addr`, então o cliente não consegue forjar o próprio IP; não troque para `framework` nem volte a usar `$proxy_add_x_forwarded_for`. O frontend lê a chave pública em `GET /api/config` e carrega o widget de `challenges.cloudflare.com` (liberado no CSP do Nginx) com `appearance: interaction-only`: a verificação roda em segundo plano e o widget só aparece quando o Cloudflare pede interação. Com o Turnstile ligado (`TURNSTILE_ENABLED`, padrão `true`), o perfil `api` não sobe sem `TURNSTILE_SITE_KEY` e `TURNSTILE_SECRET_KEY`; o `.env.example` traz as chaves de teste da Cloudflare, que aceitam qualquer token e nunca podem ir para produção. Com várias instâncias da API, cada uma conta o limite separadamente.

**Um só app Spring, dois perfis**
- `api`: controllers REST, autenticação, publicação na fila.
- `worker`: `@RabbitListener` e módulos de scanner.
- Os dois perfis juntos formam o modo "tudo em um" (dev local e VPS de 4 GB). Com 8 GB, sobem dois containers da mesma base com perfis diferentes; o container worker roda com `SPRING_FLYWAY_ENABLED=false`.
- `backend/Dockerfile` é multi-stage, com os targets `api` (só JRE) e `worker` (JRE + Nuclei, testssl.sh e Node/retire.js).

## Estrutura do repositório

```
.
├── CLAUDE.md
├── docker-compose.yml           # stack completa
├── docker-compose.test.yml      # Juice Shop como alvo de testes
├── .env.example
├── backend/
│   ├── pom.xml
│   ├── Dockerfile               # targets: api, worker
│   └── src/main/
│       ├── java/com/websecscanner/   # pacote base provisório
│       │   ├── auth/            # OAuth2, usuário, sessão
│       │   ├── target/          # alvos e verificação de domínio
│       │   ├── scan/            # Scan, producer/consumer da fila, orquestrador
│       │   ├── finding/         # Finding, catálogo, GradeCalculator
│       │   ├── scanner/         # ScannerModule + um subpacote por módulo
│       │   ├── report/          # geração do PDF
│       │   ├── security/        # TargetGuard, ProcessRunner, rate limit
│       │   └── config/
│       └── resources/
│           ├── db/migration/    # Flyway: V1__..., V2__...
│           ├── findings/        # catálogo, um YAML por checkId (pt-BR; inglês em findings/en/)
│           ├── messages*.properties  # erros da API e de módulo (inglês e pt-BR)
│           └── templates/pdf/   # Thymeleaf só para o PDF
├── frontend/
│   └── src/
│       ├── api/                 # gerado pelo orval, não editar à mão
│       ├── features/            # scan, report, targets, auth
│       ├── components/ui/       # shadcn/ui
│       └── routes/
└── infra/
    └── nginx/
```

## Modelo de domínio

- **User:** id, provider, providerId, email, name, createdAt
- **Target:** id, ownerId, host (exato, normalizado, minúsculo), verificationToken, verificationMethod (`DNS_TXT` | `WELL_KNOWN_FILE`), verifiedAt, monitorType (`PASSIVE` | `ACTIVE` | nulo), nextScanAt
- **Scan:** id (UUID), ownerId (nulo se anônimo), url, host, type (`PASSIVE` | `ACTIVE`), status (`PENDING` | `RUNNING` | `COMPLETED` | `FAILED`), score, grade, moduleErrors (JSONB), scheduled, authenticated, createdAt, startedAt, finishedAt, expiresAt
- **Finding:** id, scanId, module, checkId, severity (`CRITICAL` | `HIGH` | `MEDIUM` | `LOW` | `INFO`), owaspCategory (ex.: `A02:2025`), evidence (JSONB), fingerprint

**Formato único de achado.** O módulo devolve só `checkId`, severidade e evidência. Título, explicação, impacto e correção vêm do catálogo `findings/<checkId>.yml` e nunca são escritos dentro do módulo:

```yaml
checkId: headers.hsts-missing
severity: MEDIUM
owasp: A02:2025
title: Cabeçalho HSTS ausente
description: O site não obriga o navegador a usar sempre HTTPS.
impact: Um atacante na mesma rede pode forçar a conexão sem criptografia.
remediation:
  nginx: 'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
  spring: 'http.headers(h -> h.httpStrictTransportSecurity(...))'
references:
  - https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security
```

## Módulos de scanner

```java
public interface ScannerModule {
    String id();                      // "headers", "tls", "nuclei"...
    Set<ScanType> supportedTypes();   // PASSIVE, ACTIVE
    List<ModuleFinding> scan(ScanContext ctx) throws ScannerException;
}

// checkId, severidade, evidência e fingerprintKey (distingue ocorrências do mesmo checkId, ex.: nome do cookie)
record ModuleFinding(String checkId, Severity severity, Map<String, Object> evidence, String fingerprintKey)
```

Os módulos passivos leem a página pelo `ctx.page()` (`TargetPage`), que faz o GET uma vez por scan e é compartilhado entre eles; a lógica de análise fica numa classe pura (`HeadersAnalyzer`, `CookiesAnalyzer`), testada com fixtures. A evidência de cookies guarda só nome e atributos, nunca o valor. Se todos os módulos que acessam o site falharem (site inacessível), o scan fica `FAILED` em vez de receber nota, mesmo que os módulos que só consultam DNS ou APIs do Google (`email`, `dns`, `safe-browsing`, `lighthouse`, com `ScannerModule.contactsTarget()` falso) tenham respondido.

O módulo `tls` roda o testssl.sh pelo `ProcessRunner` num `ScanWorkspace` e fixa o IP validado pelo `TargetGuard` com `--ip`, para que uma troca de DNS depois da validação não mude o alvo. A severidade vem das nossas regras no `TestsslParser`, não do campo `severity` do testssl (ele muda entre versões). Um `scanProblem` FATAL vira erro do módulo. Fora do Docker o testssl.sh não existe: desligue com `scanner.modules.tls.enabled=false` ou aponte `scanner.tools.testssl` para o executável.

O módulo `email` consulta só DNS (registros TXT pelo dnsjava, timeout de 5 s, sem cache entre scans), nunca o site. O domínio de e-mail é o host sem o `www.` inicial. O SPF segue `include`/`redirect` contando as consultas até o limite de 10 da RFC 7208 e para assim que passa dele. O DMARC sobe para o domínio pai se o subdomínio não tiver registro (nunca consulta `_dmarc.<tld>`). DKIM só é procurado em seletores comuns (`EmailAnalyzer.DKIM_SELECTORS`), por isso a ausência é INFO; chave com `p=` vazio conta como revogada, e domínios com SPF `v=spf1 -all` (não enviam e-mail) não recebem o achado de DKIM. Nos testes de integração ele fica desligado com `scanner.modules.email.enabled=false`.

O módulo `dns` (PASSIVE e ACTIVE) também consulta só DNS (`DnsjavaQuery`, dnsjava, timeout de 5 s, sem cache), nunca o site. O `DnsAnalyzer` sobe do host até o domínio logo abaixo do TLD (sem consultar o TLD): o primeiro nome com registro CAA, seguindo CNAME como na RFC 8659, resolve o CAA; sem nenhum, `dns.caa-missing` (LOW). O ápice da zona é o primeiro nome com SOA próprio (uma resposta de SOA com outro dono veio de um CNAME); sem registro DS nele, `dns.dnssec-missing` (INFO, porque muitos sites grandes não usam DNSSEC). As fixtures são respostas reais do `dig +noall +answer`. Nos testes de integração ele fica desligado com `scanner.modules.dns.enabled=false`.

O módulo `js-libs` usa os scripts do `TargetPage.scripts()` (o `ScriptExtractor` lê o HTML com jsoup: até 30 `<script src>` http/https e 20 scripts inline; blocos JSON e templates ficam de fora; cada script externo é baixado pelo `TargetGuard` + `GuardedHttpClient`, orçamento de 2 min, 1 MB por arquivo), descarta os inline com menos de 200 caracteres, salva como `<n>/<nome do arquivo>` no `ScanWorkspace` (o retire.js também detecta pelo nome) e roda `retire --path ... --outputformat json --exitwith 0`. O repositório de vulnerabilidades fica em cache em `scanner.tools.retire-cache-dir`. Um achado `js-libs.vulnerable-library` por biblioteca (`fingerprintKey` = nome do componente), com a maior severidade das falhas; `errors` no JSON do retire vira erro do módulo, para que uma falha ao baixar o repositório não pareça "nada encontrado". Fora do Docker: `scanner.modules.js-libs.enabled=false` ou `scanner.tools.retire`.

O módulo `js-secrets` (PASSIVE e ACTIVE) procura credenciais no HTML da página e nos scripts externos que ela carrega. Os scripts vêm do `TargetPage.scripts()` (`HttpTargetPage`: `ScriptExtractor` + download pelo `TargetGuard` e `GuardedHttpClient`, orçamento de 2 min, uma vez por scan), o mesmo que o `js-libs` usa, então nada é baixado duas vezes. O `SecretScanner` só reconhece formatos com prefixo ou estrutura própria (PEM de chave privada, AWS `AKIA`/`ASIA`, Stripe `sk_live`/`rk_live`, GitHub, GitLab, Slack, SendGrid, OpenAI, Anthropic, npm, webhooks do Slack e do Discord, chave `AIza` do Google) e ignora exemplos (`EXAMPLE`, `your_`...). Três checkIds: `js-secrets.server-secret` (CRITICAL), `js-secrets.webhook-url` (MEDIUM) e `js-secrets.google-api-key` (LOW, porque a chave do Google pode ser pública se estiver restrita). A evidência traz o tipo (nome em inglês), o valor mascarado (começo e tamanho) e até 3 URLs onde aparece; o valor inteiro nunca é guardado, e o `fingerprintKey` é o tipo + o começo do SHA-256 do valor. Os testes montam as chaves falsas em tempo de execução, para nenhum arquivo do repositório parecer ter uma credencial de verdade.

O módulo `content` (PASSIVE e ACTIVE) analisa só o HTML que o `TargetPage.main()` já baixou, sem buscar nada (`ContentAnalyzer`, jsoup). Aponta scripts (`content.script-without-sri`, MEDIUM) e CSS (`content.style-without-sri`, LOW) de outro site sem o atributo `integrity`; o mesmo site é o host da página sem o `www.` e os subdomínios dele, e serviços cujo script muda sem trocar a URL (tag managers, captchas, pagamento, widgets sociais: `ContentAnalyzer.SRI_EXEMPT_HOSTS`) ficam de fora. Numa página HTTPS, aponta conteúdo misto ativo (scripts, CSS, iframes e objetos por `http://`, `content.mixed-active`, MEDIUM) e passivo (imagens e mídia, `content.mixed-passive`, LOW), exceto quando a CSP (header ou `<meta>`) tem `upgrade-insecure-requests`; formulários com `action` em `http://` viram `content.form-insecure-action` (MEDIUM), e um campo de senha numa página HTTP ou enviado para `http://` vira `content.password-over-http` (HIGH). Cada checkId é um achado só, com o número de ocorrências e até 10 URLs. As fixtures são o HTML real de jquery.com e www.gov.br.

O módulo `nuclei` (só ACTIVE) usa os templates fixados na imagem (`NUCLEI_TEMPLATES_VERSION` no Dockerfile, só a pasta `http/`, em `/opt/nuclei-templates`; nada é baixado durante o scan). Roda só templates HTTP com as tags de `NucleiModule.TAGS`, exclui `EXCLUDED_TAGS` (dos, intrusive, fuzz, dast, bruteforce, default-login, takeover, oast...) e os templates que repetem nossos módulos (`NucleiParser.DUPLICATE_TEMPLATES`), sem interactsh (`-no-interactsh`), só redirecionamentos no mesmo host, `-rate-limit 30`, `-max-time 10m` e `-restrict-local-network-access` (tirado só quando o próprio alvo está num IP interno, o que só acontece pela allowlist de teste). O `NucleiParser` agrupa os milhares de templates em seis checkIds por tag (`nuclei.known-cve`, `exposed-panel`, `exposed-data`, `misconfiguration`, `other` e um único `nuclei.technology` INFO com a lista de tecnologias); a severidade vem do template e o `fingerprintKey` é o caminho do template (o `template-id` vira `cluster-<hash>` quando o Nuclei agrupa templates). Contra o Juice Shop, uma rodada leva ~6 min. Os tempos de `nuclei` (10 min) e `zap` (~14 min) cabem juntos no limite global de 30 min do scan.

O módulo `zap` (só ACTIVE) fala com a API JSON do ZAP por um cliente próprio (`ZapClient`, JDK HttpClient; o `zap-clientapi` não foi usado para não trazer mais uma dependência por meia dúzia de chamadas). Cada scan cria um contexto `websec-<scanId>` que inclui só a origem exata do alvo, roda o spider tradicional (2 min) e o AJAX spider (2 min, 1 navegador; necessário em SPAs, desligável com `scanner.modules.zap.ajax-spider=false`) e o scan ativo com a política `websec-conservative` (força LOW, limiar MEDIUM, 2 threads, 100 ms entre requisições, 10 min no máximo) sem as regras de `ZapModule.DISABLED_RULES` (DoS, Heartbleed, SQLi por tempo, XSS persistente, Log4Shell/OAST, metadados de nuvem, alfa/beta). No fim, o contexto e os dados do site são apagados do ZAP. No scan autenticado, o worker faz login com a conta A (`SessionLogin`, o mesmo do `access-control`; se o login falhar, o ZAP roda sem login) e uma regra do replacer do ZAP (`websec-session-<scanId>-<n>`) põe o header da sessão (`Authorization` ou `Cookie`) só nas requisições do spider tradicional, do scan ativo e do `accessUrl` (iniciadores 2, 3 e 6) e só na origem do alvo; o navegador do AJAX spider continua sem login, para não clicar pela conta. As páginas da conta A informadas no scan entram como semente (`core/accessUrl`). URLs com sair, excluir, desativar, senha, reset ou troca de e-mail (`ZapModule.RISKY_WORDS`) ficam fora do contexto, do spider e do scan ativo, e o spider não envia formulários POST. O `ZapClient` fala com a API do ZAP só por POST, para a sessão nunca ficar numa URL; a regra é apagada no fim (e qualquer sobra, antes de cada scan), e a evidência dos alertas passa pelo `ZapModule.redact`, que mascara o valor da sessão. A tela avisa que só contas de teste podem ser usadas. Antes dos spiders, o worker procura uma especificação OpenAPI/Swagger em caminhos comuns do próprio host (`OpenApiSeeds.SPEC_PATHS`, inclusive o `swagger-ui-init.js` do swagger-ui-express, que traz o `swaggerDoc` embutido), baixada pelo `TargetGuard` + `GuardedHttpClient` (orçamento de 2 min). O `OpenApiSeeds` lê OpenAPI 3 e Swagger 2 (JSON ou YAML), monta até 100 requisições de exemplo (parâmetros de caminho e de query e corpo JSON a partir de `example`, `default`, `enum` e do tipo, com `$ref` locais) e o ZAP as recebe por `core/sendRequest`, para o scan ativo atacar endpoints que nenhum link mostra. Só GET, POST, PUT e PATCH: DELETE nunca roda, nem as URLs arriscadas; o host do `servers`/`host` da especificação é ignorado e tudo vai para a origem do scan. O importador do próprio ZAP não é usado porque ele envia todas as operações. As opções do ZAP são globais: um ZAP por worker. O `ZapAlertParser` ignora confiança baixa e os alertas passivos que repetem `headers`/`cookies`; ataques viram achado por regra + caminho + parâmetro (SQLi e injeção de código com risco alto são CRITICAL); outros alertas médios/altos viram um `zap.other` por regra, com o número de ocorrências.

O módulo `cors` (só ACTIVE) faz GET na URL do scan (e, no scan autenticado, em até 5 páginas da conta A, sem a sessão) pelo `GuardedHttpClient.exchange`, sem seguir redirecionamento, uma vez para cada `Origin` de `CorsAnalyzer.Probe`: um domínio reservado (`https://websec-cors.example`), o host do alvo seguido desse domínio (pega checagens por prefixo), `null` e, em alvo HTTPS, a versão `http://` do próprio host (100 ms entre requisições, só os headers são lidos). Só conta quando `Access-Control-Allow-Origin` repete exatamente a origem enviada (`*` nunca vale com cookies): com `Access-Control-Allow-Credentials: true` viram `cors.any-origin-credentials` (HIGH), `cors.null-origin-credentials` (HIGH) e `cors.insecure-origin-credentials` (MEDIUM); a origem qualquer sem credenciais vira `cors.any-origin` (LOW). Um achado por checkId e caminho (`fingerprintKey`).

O módulo `safe-browsing` (PASSIVE e ACTIVE) consulta só o Google, nunca o site: um `GET https://safebrowsing.googleapis.com/v5/urls:search` com a URL do scan e a página inicial do host, chave no header `X-Goog-Api-Key` (fora da URL e dos logs). Ameaça encontrada vira um único `safe-browsing.listed` CRITICAL com os tipos e as URLs marcadas; resposta diferente de 200 vira erro do módulo, sem registrar o corpo. Sem `SAFE_BROWSING_API_KEY` o bean nem é criado e os scans seguem sem essa verificação (`scanner.modules.safe-browsing.enabled=false` também desliga). A API do Safe Browsing é para uso não comercial; se o projeto virar comercial, trocar pela Web Risk API. As fixtures seguem o formato documentado da v5 (ainda não há chave para capturar uma resposta real).

O módulo `lighthouse` (PASSIVE e ACTIVE) usa a PageSpeed Insights API: o Lighthouse roda nos servidores do Google, que abrem a página pública como um navegador. Assim nenhum navegador roda no worker e nada aqui busca os recursos da página (que podem apontar para qualquer endereço, inclusive interno). Perfil de celular, textos do Lighthouse em inglês (`locale=en`, ficam na evidência e não são traduzidos), timeout de 2 min, chave no header `X-Goog-Api-Key`; sem `PAGESPEED_API_KEY` o bean não é criado (sem chave, a cota anônima do Google é compartilhada e quase sempre está esgotada). O `LighthouseParser` gera um único `lighthouse.scores` INFO com as quatro notas (0 a 100), as métricas de carregamento e até 8 itens reprovados por categoria (exceto desempenho, que mostra as métricas); INFO de propósito, para não mexer na nota A–F. Na tela ele sai da lista de achados e vira o cartão "Desempenho e acessibilidade" (`QualityCard`); no PDF aparece como achado informativo. As fixtures são relatórios reais do Lighthouse 13.7 (CLI) do example.com e do uol.com.br, cortados nos campos lidos e dentro do envelope da PSI.

O módulo `access-control` (só ACTIVE, só no scan autenticado) testa controle de acesso com duas contas de teste do usuário. As credenciais vêm no `POST /api/scans` (`authentication`: `loginType` `FORM` ou `JSON`, URL de login, nomes dos campos, `tokenPath` opcional, contas A e B, até 20 páginas da conta A) e só valem com `type: ACTIVE` em site verificado; a API recusa com `422` e `reason` (`ACTIVE_REQUIRED`, `NOT_CONFIGURED`, `OTHER_HOST`, `SAME_ACCOUNT`) e exige que a URL de login e as páginas sejam do host e da porta exatos do scan. Elas nunca vão para o banco nem para o log e nunca voltam na API: o `CredentialsSealer` cifra com AES-256-GCM (chave `SCAN_CREDENTIALS_KEY`, 32 bytes em base64, a mesma na api e no worker; sem ela o scan autenticado fica desligado), com o `scanId` como dado associado e validade de 2 h (`scanner.credentials.ttl`), dentro da `ScanRequestedMessage` (`sealedCredentials`); o `toString` dos records esconde as senhas. O worker abre a mensagem só na memória (`AuthContext` no `ScanContext`; se não abrir, o motivo vira o erro do módulo) e o banco guarda só `scan.authenticated` (V7). O módulo entra pelo `ScannerModule.appliesTo` e faz login com A e B pelo `GuardedHttpClient.exchange` (uma requisição, sem seguir redirecionamento, para a sessão nunca sair do alvo): `tokenPath` vira `Authorization: Bearer`, senão valem os cookies do `Set-Cookie`. Depois faz só GET em cada página como A, sem login e como B (100 ms entre requisições, 5 min no máximo) e o `AccessControlAnalyzer` compara: resposta 2xx com o mesmo conteúdo de A (similaridade de tokens ≥ 0,9) vira `access-control.unauthenticated` (sem login) ou `access-control.other-account` (IDOR), HIGH, `fingerprintKey` = caminho; a evidência tem só status, tamanhos e similaridade. Login recusado, token ausente ou nenhuma página legível pela conta A viram erro do módulo com mensagem própria (`ScannerException.forUser`). Antes do POST de login, o `SessionLogin` faz um GET da URL de login para os logins protegidos por CSRF: guarda os cookies que ela cria (mandados no POST e mantidos na sessão), manda junto os campos ocultos do formulário que tem o campo de senha (login `FORM`) e copia um token de `<meta name="csrf-token">` (ou `_csrf` + `_csrf_header` do Spring) ou dos cookies `XSRF-TOKEN`/`csrftoken` para os headers `X-CSRF-Token`, `X-XSRF-TOKEN` ou `X-CSRFToken`. Uma API de login que não responde a GET só não contribui nada. Nada disso vai para o log ou para o banco. O mesmo módulo analisa o JWT do login (`JwtAnalyzer`): procura um token `eyJ...` nos headers que a conta A envia (Bearer ou cookie) e, sem rede, aponta `jwt.unsigned` (alg `none` ou sem assinatura, CRITICAL), `jwt.weak-secret` (HMAC assinado com um segredo da lista `resources/jwt/common-secrets.txt`, CRITICAL), `jwt.long-lived` (sem `exp` ou validade acima de 7 dias, LOW) e `jwt.sensitive-claims` (claims como `password`, `secret` ou `totpSecret` com valor, MEDIUM). Depois faz um único GET na primeira página privada da conta A com uma cópia do token sem assinatura (`alg: none`); se ela devolver o mesmo conteúdo, vira `jwt.none-accepted` (CRITICAL). A evidência nunca traz o token, o valor dos claims nem o segredo (só o tamanho e os 2 primeiros caracteres). Scans autenticados só são comparados com scans autenticados. Na tela, o formulário fica recolhido em "Scan ativo autenticado" no cartão do site verificado; as senhas são limpas do formulário depois do envio.

O módulo `subdomains` (PASSIVE e ACTIVE, `contactsTarget()` falso) procura os subdomínios do domínio (host sem o `www.` inicial) nos registros de Certificate Transparency pela API do Cert Spotter da SSLMate (`CertSpotterClient`, JDK HttpClient, 30 s, sem seguir redirecionamento; `api.certspotter.com/v1/issuances?include_subdomains=true&expand=dns_names`). O crt.sh foi a primeira escolha, mas responde 502 com frequência. Sem `CERTSPOTTER_API_KEY` a cota grátis é pequena (cerca de 10 consultas por hora), então só a primeira página (100 certificados) é lida; com a chave (header `Authorization: Bearer`), até 5 páginas pelo header `Link`, só no mesmo host da API. HTTP 429 na primeira página vira erro do módulo com mensagem própria. O `SubdomainAnalyzer` verifica até 100 nomes em 3 min: segue a cadeia de CNAME (até 8 saltos, pelo `DnsQuery`); se o destino final não existe (NXDOMAIN, `DnsQuery.exists`), vira `subdomains.takeover` (HIGH) quando a cadeia passa por um serviço de `TakeoverProviders` (S3, GitHub Pages, Heroku, Azure...) e `subdomains.dangling-cname` (MEDIUM) quando não; se existe e o serviço tem uma página de "não encontrado" conhecida, faz um GET da página inicial do subdomínio (https, depois http) pelo `TargetGuard` + `GuardedHttpClient`, no máximo 20 e com 100 ms entre eles, e o texto da página vira `takeover`. Nada é registrado nem reivindicado. Um `subdomains.discovered` INFO traz o total, quantos foram verificados e até 30 nomes. Nos testes de integração ele fica desligado.

O módulo `security-txt` (PASSIVE e ACTIVE) faz um GET em `/.well-known/security.txt` da origem do scan pelo `TargetGuard` + `GuardedHttpClient` (o mesmo que um navegador buscaria). O `SecurityTxtAnalyzer` (RFC 9116) trata como ausente (`security-txt.missing`, INFO) qualquer resposta diferente de 200, fora de `text/plain` ou que pareça HTML (SPAs respondem 200 com o `index.html`); sem `Contact` ou sem `Expires` válido (ISO 8601; aceita o `z` minúsculo da RFC 3339) vira `security-txt.incomplete` (LOW); `Expires` no passado vira `security-txt.expired` (LOW).

O módulo `waf` (PASSIVE e ACTIVE) só lê os headers da página que o `TargetPage.main()` já baixou (`WafDetector`): Cloudflare, Akamai, Imperva, Sucuri, CloudFront, AWS WAF, Fastly, Azure Front Door, Vercel, Netlify, Google Cloud, F5 BIG-IP ASM e Barracuda, cada um como CDN, WAF ou os dois. É só informativo: `waf.detected` (INFO, com os serviços e os nomes dos headers ou cookies que os identificaram, nunca os valores) ou `waf.not-detected` (INFO). Nenhuma tentativa de contornar a proteção é feita.

O módulo `zone-transfer` (só ACTIVE, `contactsTarget()` falso) pede a transferência da zona (AXFR) aos servidores de nomes autoritativos. É só ACTIVE porque um AXFR não é algo que um navegador faria (regra 1). O ápice da zona vem do SOA (`DnsAnalyzer.zoneApex`), os NS são consultados (até 4) e cada um é contatado pelo primeiro IP público dele: NS que só resolvem para endereço bloqueado (`BlockedAddresses`) são pulados. O `DnsjavaAxfrClient` (dnsjava `ZoneTransferIn`, 10 s, porta 53) para em 5.000 registros e guarda só a contagem e até 20 nomes; zona entregue vira `dns.zone-transfer` (HIGH, `fingerprintKey` = NS). Para conferir manualmente, `zonetransfer.me` (digi.ninja) libera o AXFR de propósito.

O `JuiceShopIntegrationTest` (`@Tag("juice-shop")`) fica fora do `./mvnw verify` e só roda pelo perfil Maven `juice-shop`, dentro da pilha `--profile it` do `docker-compose.test.yml`: imagem `it` do Dockerfile (JDK + as mesmas ferramentas do worker), Postgres, RabbitMQ e ZAP descartáveis, redes `it-data` (interna) e `it-scan`. Ele usa o perfil Spring `test` com `scanner.test-allowlist=juice-shop,juice-shop:3000`, cadastra e verifica o alvo (DNS falso devolvendo o token do usuário) e roda um scan ACTIVE autenticado de verdade (contas de demonstração do Juice Shop, cesta `/rest/basket/1`), exigindo `COMPLETED`, nenhum erro de módulo e achados de `headers`, `nuclei`, `zap`, `access-control` e do JWT (`jwt.none-accepted`, `jwt.long-lived`, `jwt.sensitive-claims`).

O catálogo (`finding/FindingCatalog`) é carregado na inicialização e o app não sobe se uma entrada estiver incompleta, com `owasp` fora do formato `Axx:2025` ou com o nome do arquivo diferente do `checkId`. Só entradas `INFO` podem omitir o `owasp` (hoje, só o `lighthouse.scores`, que não é falha de segurança). A API devolve cada achado já com título, descrição, impacto, correção e referências do catálogo, no idioma da requisição (`findings/en/` para inglês).

O orquestrador (`scan/ScanOrchestrator`) recebe `List<ScannerModule>` por injeção e roda os compatíveis com o tipo do scan. O `fingerprint` é o SHA-256 de `módulo + checkId + fingerprintKey`, estável entre scans (base da comparação da Fase 4). Erros de módulo vão para `moduleErrors` como código de mensagem genérico (`I18n.code`, traduzido na leitura); o log registra só a classe da exceção.

| Módulo | Tipo | Ferramenta | Verifica |
|---|---|---|---|
| `headers` | PASSIVE | `GuardedHttpClient` | HSTS, CSP, X-Content-Type-Options, frame-ancestors/X-Frame-Options, Referrer-Policy, Permissions-Policy, versão exposta no header `Server`, redirecionamento HTTP→HTTPS |
| `cookies` | PASSIVE | `GuardedHttpClient` | flags Secure, HttpOnly e SameSite |
| `tls` | PASSIVE | testssl.sh (`-p -s -S --jsonfile --ip <IP validado>`) | versões de TLS, cifras fracas, certificado (sem testes de vulnerabilidade `-U`) |
| `email` | PASSIVE | dnsjava | SPF, DMARC e DKIM (seletores comuns) |
| `dns` | PASSIVE | dnsjava | registro CAA e DNSSEC da zona |
| `js-libs` | PASSIVE | retire.js (`--outputformat json`) | bibliotecas JS com falhas conhecidas (baixa só os JS que a página referencia, via `TargetGuard`) |
| `js-secrets` | PASSIVE | expressões regulares (`SecretScanner`) | chaves privadas, tokens e chaves de API no HTML e nos scripts da página |
| `content` | PASSIVE | jsoup (`ContentAnalyzer`) | scripts e CSS de terceiros sem SRI, conteúdo misto, formulários e senhas por HTTP |
| `nuclei` | ACTIVE | Nuclei (`-jsonl`) | tecnologias e versões, CVEs, arquivos e painéis expostos, configurações inseguras |
| `zap` | ACTIVE | ZAP (spider + AJAX spider + active scan) | injeção, XSS e demais testes de aplicação, inclusive endpoints da especificação OpenAPI do site (logado com a conta A no scan autenticado) |
| `cors` | ACTIVE | `GuardedHttpClient` | origem de outro site, `null` ou `http://` aceita pelo CORS com credenciais |
| `safe-browsing` | PASSIVE | Google Safe Browsing API v5 (`urls:search`) | site em lista de bloqueio do Google (malware, phishing, software indesejado) |
| `lighthouse` | PASSIVE | PageSpeed Insights API v5 (Lighthouse do Google) | desempenho, acessibilidade, práticas recomendadas e SEO (fora da nota de segurança) |
| `subdomains` | PASSIVE | Cert Spotter (Certificate Transparency) + dnsjava | subdomínios nos certificados públicos e subdomain takeover (CNAME para recurso inexistente em S3, GitHub Pages, Heroku, Azure...) |
| `security-txt` | PASSIVE | `GuardedHttpClient` | `/.well-known/security.txt` (RFC 9116): presença, `Contact` e `Expires` |
| `waf` | PASSIVE | headers da página | WAF e CDN na frente do site (informativo) |
| `zone-transfer` | ACTIVE | dnsjava (AXFR) | transferência de zona liberada nos servidores de nomes |
| `access-control` | ACTIVE (autenticado) | `GuardedHttpClient` | páginas de uma conta lidas sem login ou por outra conta (IDOR), com duas contas de teste; falhas do JWT do login |

## Nota (A–F)

Regra inicial: a pontuação começa em 100 e cada `checkId` distinto desconta uma vez: CRITICAL −40, HIGH −15, MEDIUM −5, LOW −1, INFO 0 (mínimo 0). Nota: A ≥ 90, B ≥ 80, C ≥ 70, D ≥ 60, F < 60. Se a regra mudar, atualizar aqui e nos testes do `GradeCalculator`.

## Comandos

Criados na Fase 0.

```bash
# dependências locais
docker compose up -d postgres rabbitmq zap

# backend em modo "tudo em um"
cd backend
./mvnw spring-boot:run -Dspring-boot.run.profiles=api,worker
./mvnw verify                  # rodar antes de concluir qualquer tarefa

# frontend
cd frontend
npm install
npm run dev                    # http://localhost:5173, proxy /api → :8080
npm run generate:api           # regenera o cliente a partir de /v3/api-docs; rodar após mudar a API
                               # (outra porta ou arquivo: OPENAPI_URL=http://localhost:8081/v3/api-docs npm run generate:api)
npm run lint && npm test

# stack completa
docker compose up --build
# deploy com HTTPS (SITE_DOMAIN no .env)
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build

# alvo vulnerável para testes de integração
docker compose -f docker-compose.test.yml up -d   # Juice Shop em http://localhost:3000
# scan ativo completo do Juice Shop com as ferramentas reais (JuiceShopIntegrationTest, ~15 min)
docker compose -f docker-compose.test.yml --profile it up --build --exit-code-from backend-it
```

**Deploy (VPS):** `SITE_DOMAIN=<host>` no `.env` (com o DNS apontando para a VPS) e `docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build`. A imagem do Nginx traz `infra/nginx/app.conf` (o site: React, `/api`, OAuth2 e os headers de segurança), incluído pelo `default.conf` (HTTP na porta 80, uso local) e pelo `https.conf.template`. Com `SITE_DOMAIN`, o `10-websec-https.sh` (em `/docker-entrypoint.d`) troca o `default.conf` pelo `acme.conf.template` (só o desafio ACME; o resto responde `503`) até o certificado do Let's Encrypt existir, e então pelo `https.conf.template`: HTTP vira `301` para HTTPS (menos o desafio), TLS 1.2 e 1.3 com as cifras "intermediate" da Mozilla, HTTP/2, HSTS de 1 ano e `444`/handshake recusado para qualquer outro nome. Um laço do script confere o certificado a cada minuto enquanto ele não existe e a cada 6 h depois, e recarrega o Nginx para pegar a renovação. Antes de subir, instale o bloqueio dos metadados da nuvem (`infra/firewall/`, regra 2). O primeiro certificado é pedido uma vez com o `certbot certonly --webroot` descrito no `docker-compose.prod.yml` (o dono aceita os termos do Let's Encrypt e informa o e-mail); o serviço `certbot` renova duas vezes por dia quando vence.

**Configuração local:** `cp .env.example .env` e troque os valores. O backend lê o `.env` da raiz (`spring.config.import`); no Docker as mesmas chaves chegam como variáveis de ambiente. Redes do Compose: `backend-net` (Postgres, RabbitMQ, backend), `scan-net` (ZAP, backend) e `web` (Nginx, backend). Fora o Nginx, as portas só escutam em `127.0.0.1`.

**Portas:** Spring 8080 · Vite 5173 · ZAP 8090 (interna) · RabbitMQ 5672 / painel 15672 (só local) · Postgres 5432 (só local) · Juice Shop 3000.

## Convenções

**Java**
- Pacotes por funcionalidade (como na estrutura acima), não por camada.
- Records para DTOs e mensagens da fila; injeção por construtor; sem Lombok.
- Erros da API em `ProblemDetail` (RFC 9457), com mensagens do `messages*.properties` no idioma da requisição.
- Entidades JPA nunca saem pela API: sempre mapear para DTO.
- Toda mudança de banco é uma migration Flyway nova; nunca editar uma migration já aplicada.
- Cada módulo de scanner tem teste unitário do parser usando saída real da ferramenta salva em `src/test/resources/fixtures/<módulo>/`. Testes unitários nunca executam a ferramenta. Para `headers` e `cookies`, a fixture é a resposta real de `curl -s -o /dev/null -D -`, com o valor dos cookies trocado por `REDACTED`.

**Frontend**
- Chamadas à API só pelo cliente gerado + hooks do TanStack Query; nada de `fetch` solto. O orval usa o `src/lib/api-fetch.ts` como mutator: ele envia `X-XSRF-TOKEN` e transforma qualquer resposta fora de 2xx em `ApiError` com o `ProblemDetail`, então erros chegam ao TanStack Query como erro.
- No backend, os DTOs da API marcam os campos sempre presentes com `@Schema(requiredMode = REQUIRED)` e cada endpoint tem `@Operation(operationId = ...)` e os `@ApiResponse` de erro, para o cliente gerado ter tipos e nomes estáveis (`useCreateScan`, `useGetScan`).
- Código organizado por feature em `src/features/<feature>`.
- Visual: um só tema escuro e monocromático (grafite e branco), inspirado nas páginas da Apple. Os tokens ficam no `:root` do `src/index.css` (não há tema claro; a variante `dark:` sempre vale), com as fontes do sistema (San Francisco no Mac, sem web font) e as classes `page-title`, `eyebrow`, `glass` e `radar`. Cor só para significado: severidade, nota e estado (`labels.ts`). Botões em pílula; superfícies com `rounded-2xl`/`rounded-3xl`.
- Nunca editar `src/api/` à mão.
- Status do scan: o `useScanEvents` acompanha `GET /api/scans/{id}/events` por `EventSource` (única chamada fora do cliente gerado, porque o orval não lê streams) e recarrega o scan quando o status muda; o polling continua como reserva (2,5 s sem stream, 15 s com o stream aberto) e para quando o scan conclui.

**Geral**
- Commits no padrão Conventional Commits (`feat:`, `fix:`, `chore:`, `test:`...).
- Não adicionar dependência nova sem explicar o motivo.

## Como trabalhar neste repositório

- Seguir o roadmap fase por fase; não adiantar fases sem pedido.
- Antes de concluir uma tarefa, `./mvnw verify` e `npm run lint && npm test` precisam passar.
- Ao concluir um item do roadmap, marcar o checkbox abaixo.
- Para adicionar um módulo de scanner: (1) implementar `ScannerModule`; (2) escrever o parser com teste usando fixture; (3) criar as entradas no catálogo `findings/`; (4) adicionar a linha na tabela de módulos acima.
- Se uma decisão de arquitetura mudar, atualizar este arquivo no mesmo commit.

## Roadmap

### Fase 0: Fundação
- [x] Estrutura do repositório (backend Maven + frontend Vite)
- [x] docker-compose com Postgres, RabbitMQ e ZAP (rede `scan-net`); `.env.example`
- [x] Spring Boot com perfis `api` e `worker`; health check (Actuator)
- [x] Flyway V1 (tabelas `scan` e `finding`)
- [x] Filas `scan.requested` e `scan.requested.dlq` declaradas
- [x] React com rotas, Tailwind e shadcn/ui; proxy `/api` no Vite
- [x] CI no GitHub Actions rodando build, lint e testes

### Fase 1: Primeiro scan passivo (sem login)
- [x] `TargetGuard` com testes cobrindo cada faixa bloqueada e redirecionamentos
- [x] `ProcessRunner` com timeout e limite de saída
- [x] `POST /api/scans` (só PASSIVE, anônimo) → fila → worker → status
- [x] Módulos `headers` e `cookies`
- [x] Módulo `tls`
- [x] Módulo `email`
- [x] Catálogo pt-BR dos achados desses módulos
- [x] `GradeCalculator` com testes
- [x] Telas: campo de URL → página do scan com progresso → relatório agrupado por severidade e categoria OWASP
- [x] Limite de uso por IP (Bucket4j) + Turnstile
- [x] Expiração de scans anônimos (7 dias)

### Fase 2: Contas e verificação de domínio
- [x] Login OAuth2 (GitHub e Google), sessão + CSRF
- [x] Cadastro de alvos e verificação por DNS TXT e `.well-known`
- [x] Histórico de scans do usuário
- [x] Testes de isolamento entre usuários em todos os endpoints

### Fase 3: Scan ativo
- [x] Revalidação da verificação no worker antes de cada scan ativo
- [x] Módulo `js-libs`
- [x] Módulo `nuclei` (sem templates de DoS ou intrusivos, com rate limit)
- [x] Módulo `zap` (spider restrito ao host, política conservadora)
- [x] Timeout global, retry e DLQ testados
- [x] Testes de integração contra o Juice Shop (perfil `test`)

### Fase 4: Relatório
- [x] PDF do relatório
- [x] Gráfico de evolução da nota (Recharts)
- [x] Comparação entre scans: achados novos, corrigidos e persistentes

### Fase 5: Extras (opcional)
- [x] Módulo `safe-browsing`
- [x] Lighthouse (desempenho e acessibilidade)
- [x] Progresso em tempo real via SSE
- [x] Scans agendados (monitoramento semanal)
- [x] Scan autenticado (controle de acesso com duas contas)

### Fase 6: Cobertura de ataques
- [x] Módulo `js-secrets` (chaves e tokens expostos no HTML e nos scripts)
- [x] Análise do JWT do login do scan autenticado (`alg: none`, algoritmo fraco, expiração longa, segredo HS256 comum)
- [x] ZAP autenticado com a sessão da conta A (sem logout, exclusão e troca de senha; só contas de teste)
- [x] Importar a especificação OpenAPI/Swagger do site no ZAP (mesmo host)

### Fase 7: Novos módulos
- [x] Módulo `content` (SRI, conteúdo misto, formulários e senhas por HTTP)
- [x] Módulo `dns` (CAA e DNSSEC)
- [x] Módulo `cors` (origem refletida com credenciais)

### Fase 8: Produção e login com CSRF
- [x] Login com token CSRF no scan autenticado (campos ocultos, meta e cookie de CSRF)
- [x] HTTPS e HSTS no Nginx com certificado do Let's Encrypt
- [x] Bloqueio dos metadados da nuvem (`169.254.169.254`) para os containers

### Fase 9: Idiomas
- [x] Interface, relatório, PDF, catálogo e erros da API em inglês (padrão) e português, com seletor EN | PT

### Fase 10: Novos módulos passivos
- [x] Módulo `subdomains` (Certificate Transparency e subdomain takeover)
- [x] Módulo `security-txt` (RFC 9116)
- [x] Módulo `waf` (WAF e CDN, informativo)
- [x] Módulo `zone-transfer` (AXFR, só no scan ativo)

## Fora de escopo

- Cobrança, planos e pagamentos
- Teste de carga ou DDoS (só no futuro, com opt-in explícito do dono do site)
- Scan de redes, IPs ou portas arbitrárias: apenas aplicações web em 80/443
- App mobile
