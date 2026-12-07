# websec-scanner

**English** · [Português](README.pt-BR.md)

A free web application security scanner (a study project). Enter a URL and get an **A to F grade** and a **report** that explains what is wrong, why it matters and how to fix it, on screen and as a PDF. The interface, the findings and the PDF are available in **English** (default) and **Brazilian Portuguese**.

Built for developers, freelancers, agencies and small businesses without a security team. Findings follow the **OWASP Top 10:2025** categories.

## What it checks

| Type | Who can run it | What it tests |
|---|---|---|
| **Passive** | anyone, on any public site (rate limited) | HTTPS and certificate (testssl.sh), security headers, cookies, SPF/DMARC/DKIM, CAA and DNSSEC, vulnerable JS libraries (retire.js), keys and tokens exposed in the page code, scripts without SRI and mixed content, security.txt, WAF/CDN detection, subdomains from Certificate Transparency and subdomain takeover, Google block list (Safe Browsing), performance and accessibility (Lighthouse, outside the grade) |
| **Active** | logged-in users only, on a **verified** domain | everything in passive + Nuclei (CVEs, exposed panels and files), OWASP ZAP (injection, XSS and more, including the endpoints in the site's OpenAPI/Swagger spec), misconfigured CORS and DNS zone transfer (AXFR) |
| **Authenticated active** | the same, with two test accounts | a user's page read without login or by another user (IDOR), flaws in the login JWT (`alg: none`, weak secret, long validity) and ZAP logged in |

It also has: scan history, comparison with the previous scan (new, fixed and persistent findings), a grade trend chart, weekly monitoring and real-time progress.

### How the grade works

The score starts at 100 and each kind of problem counts once: critical −40, high −15, medium −5, low −1 and info 0. The grade is **A** from 90, **B** from 80, **C** from 70, **D** from 60 and **F** below that.

## Safety of the tool itself

This tool sends traffic to third-party sites, so it has guardrails:

- **Active scans only on verified domains.** The owner proves ownership with a DNS TXT record at `_websec-verify.<host>` or the file `https://<host>/.well-known/websec-verify.txt`. The worker checks the proof again right before every scan.
- **SSRF protection.** A scan never reaches internal addresses (loopback, private networks, cloud metadata and so on) and only uses ports 80 and 443. This holds on every redirect and against DNS rebinding.
- **Controlled intensity.** One scan per worker and at most 30 minutes per scan. The tools run rate limited and with no DoS or intrusive tests.
- **Test credentials are never stored.** In the authenticated scan they travel encrypted (AES-256-GCM) only as far as the worker.

The full rules are in [CLAUDE.md](CLAUDE.md) (in Portuguese).

## Architecture

```
React (Nginx) ──/api──▶ Spring Boot [api] ──▶ PostgreSQL
                              │ scan.requested queue
                              ▼
                          RabbitMQ
                              │
                              ▼
                     Spring Boot [worker] ──▶ Nuclei · testssl.sh · retire.js · OWASP ZAP
```

- **Backend:** Java 25 and Spring Boot 4 (a single app with the `api` and `worker` profiles), PostgreSQL, Flyway, RabbitMQ and Spring Security (login with GitHub or Google).
- **Frontend:** React, TypeScript, Vite, Tailwind, shadcn/ui, TanStack Query and Recharts.
- **Infra:** Docker Compose and Nginx (HTTPS with Let's Encrypt on deploy).
- **Languages:** the frontend has its own dictionaries (`frontend/src/i18n`) and an EN | PT switch in the header; the API answers in the language of the `Accept-Language` header (or `?lang=`), with English as the default.

## Running it

### Requirements

- Docker with Docker Compose
- For development: Java 25 and Node.js 24 (version in `frontend/.nvmrc`)

### 1. Configure

```bash
cp .env.example .env
```

At least replace the `change-me` passwords (generate them with `openssl rand -base64 32`). The rest is optional:

| Variable | What it is for | Without it |
|---|---|---|
| `GITHUB_CLIENT_ID` / `_SECRET` | GitHub login | the button does not show |
| `GOOGLE_CLIENT_ID` / `_SECRET` | Google login | the button does not show |
| `SAFE_BROWSING_API_KEY` | Safe Browsing module | the module does not run |
| `PAGESPEED_API_KEY` | Lighthouse module | the module does not run |
| `CERTSPOTTER_API_KEY` | subdomain search (Certificate Transparency) | a smaller free quota: only the latest 100 certificates are read |
| `SCAN_CREDENTIALS_KEY` | authenticated scan | the authenticated scan is off |
| `TURNSTILE_SITE_KEY` / `_SECRET_KEY` | anti-bot check on anonymous scans | `.env.example` has Cloudflare's **test** keys, which must not be used in production |

Without login configured, the app only runs anonymous passive scans. The OAuth callback URLs are commented in `.env.example`.

### 2. Start everything with Docker

```bash
docker compose up --build
```

Open <http://localhost>.

### 3. Local development

```bash
# dependencies
docker compose up -d postgres rabbitmq zap

# backend (api + worker in the same process), port 8080
cd backend
./mvnw spring-boot:run -Dspring-boot.run.profiles=api,worker

# frontend, in another terminal: http://localhost:5173
cd frontend
npm install
npm run dev
```

Outside Docker, testssl.sh and retire.js may not be installed. In that case, turn the modules off with `scanner.modules.tls.enabled=false` and `scanner.modules.js-libs.enabled=false`, or point `scanner.tools.testssl` and `scanner.tools.retire` to the executables.

### First scan

1. Paste the URL on the home page and run a **passive scan**.
2. For the **active scan**: log in with GitHub or Google, add the site in **My sites** and publish the token with a DNS TXT record or the `.well-known` file. Once verified, click **Run active scan**.
3. For the **authenticated scan**: on the verified site's card, open "Authenticated active scan" and enter two **test** accounts (never real ones).

## Tests

```bash
cd backend && ./mvnw verify            # backend tests (Testcontainers: needs Docker)
cd frontend && npm run lint && npm test

# vulnerable target for manual tests: Juice Shop at http://localhost:3000
docker compose -f docker-compose.test.yml up -d

# full active scan against Juice Shop with the real tools (~15 min)
docker compose -f docker-compose.test.yml --profile it up --build --exit-code-from backend-it
```

After changing the API, run `npm run generate:api` in the frontend to regenerate the client.

## Deploying to a VPS

1. Point the domain's DNS to the VPS and set `SITE_DOMAIN=<your-domain>` in `.env`.
2. Install the cloud metadata block: `sudo infra/firewall/block-metadata.sh apply`. To apply it on every boot, use the `websec-block-metadata.service` in the same folder.
3. Start the stack:
   ```bash
   docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
   ```
4. Request the first certificate with the `certbot certonly --webroot` command described in `docker-compose.prod.yml`. Renewals are automatic.

A 4 GB VPS handles the "all in one" mode. With 8 GB you can split the api and the worker into separate containers. Only Nginx (ports 80 and 443) is exposed to the internet.

## Layout

```
backend/    Spring Boot (packages by feature: scan, scanner, target, auth, report, i18n...)
frontend/   React (src/features by feature; src/i18n has the EN and PT texts; src/api is generated, do not edit)
infra/      Nginx and firewall
CLAUDE.md   full specification, safety rules and roadmap (in Portuguese)
```

## Disclaimer

Run active scans **only on sites you own or have written permission to test**. Testing third-party systems without permission may be a crime. The project is non-commercial, and the Safe Browsing API may only be used that way. For commercial use it would have to be replaced with the Web Risk API.
