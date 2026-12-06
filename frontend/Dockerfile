# Build context: repository root (needs infra/nginx). Used by docker-compose.yml.
FROM node:24-alpine AS build
WORKDIR /app
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM nginx:1.31-alpine
COPY infra/nginx/default.conf /etc/nginx/conf.d/default.conf
COPY infra/nginx/app.conf /etc/nginx/snippets/websec-app.conf
COPY infra/nginx/https.conf.template infra/nginx/acme.conf.template /etc/nginx/websec/
COPY --chmod=755 infra/nginx/10-websec-https.sh /docker-entrypoint.d/10-websec-https.sh
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80 443
