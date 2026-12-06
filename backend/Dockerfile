# syntax=docker/dockerfile:1
# Multi-stage build with two final targets:
#   api    -> JRE only (SPRING_PROFILES_ACTIVE=api)
#   worker -> JRE + Nuclei (with pinned templates), testssl.sh and Node/retire.js (also used for the all-in-one mode)

ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_TEMPLATES_VERSION=v10.5.4
ARG TESTSSL_VERSION=3.2.5
ARG RETIRE_VERSION=6.1.2

FROM eclipse-temurin:25-jdk-noble AS build
WORKDIR /src
COPY .mvn .mvn
COPY mvnw pom.xml ./
RUN --mount=type=cache,target=/root/.m2 ./mvnw -B -q dependency:go-offline
COPY src src
RUN --mount=type=cache,target=/root/.m2 ./mvnw -B -q package -DskipTests \
    && cp target/websec-scanner-*.jar /src/app.jar

# --- scanner tools ---------------------------------------------------------------
FROM debian:trixie-slim AS nuclei
ARG NUCLEI_VERSION
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip
WORKDIR /tmp/nuclei
# Verifies the release checksum before installing.
RUN curl -fsSLO "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip" \
    && curl -fsSLO "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_checksums.txt" \
    && grep " nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip$" "nuclei_${NUCLEI_VERSION}_checksums.txt" | sha256sum -c - \
    && unzip -q "nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip" nuclei \
    && install -m 0755 nuclei /usr/local/bin/nuclei

# Pinned templates, baked into the image: scans never download templates at run time. Only the
# http/ templates are kept (the module runs HTTP templates only).
FROM debian:trixie-slim AS nuclei-templates
ARG NUCLEI_TEMPLATES_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git
RUN git clone --depth 1 --branch "${NUCLEI_TEMPLATES_VERSION}" https://github.com/projectdiscovery/nuclei-templates.git /tmp/t \
    && mkdir -p /opt/nuclei-templates \
    && mv /tmp/t/http /opt/nuclei-templates/http \
    && rm -rf /tmp/t

FROM debian:trixie-slim AS testssl
ARG TESTSSL_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates git
RUN git clone --depth 1 --branch "v${TESTSSL_VERSION}" https://github.com/testssl/testssl.sh.git /opt/testssl

FROM node:24-slim AS retire
ARG RETIRE_VERSION
RUN npm install -g --ignore-scripts "retire@${RETIRE_VERSION}"

# --- final images ----------------------------------------------------------------
FROM eclipse-temurin:25-jre-noble AS api
RUN useradd --system --uid 10001 --create-home app
WORKDIR /app
COPY --from=build /src/app.jar app.jar
USER app
ENV SPRING_PROFILES_ACTIVE=api
EXPOSE 8080
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]

FROM eclipse-temurin:25-jre-noble AS worker
# testssl.sh runtime deps (bash, hexdump, dig, ps).
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash bsdextrautils dnsutils procps \
    && apt-get clean
COPY --from=testssl --exclude=.git /opt/testssl /opt/testssl
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=nuclei-templates /opt/nuclei-templates /opt/nuclei-templates
COPY --from=retire /usr/local/bin/node /usr/local/bin/node
COPY --from=retire /usr/local/lib/node_modules/retire /usr/local/lib/node_modules/retire
RUN ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh \
    && ln -s /usr/local/lib/node_modules/retire/lib/cli.js /usr/local/bin/retire \
    && useradd --system --uid 10001 --create-home app
WORKDIR /app
COPY --from=build /src/app.jar app.jar
USER app
ENV SPRING_PROFILES_ACTIVE=worker \
    SPRING_FLYWAY_ENABLED=false
ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75", "-jar", "/app/app.jar"]

# Juice Shop integration test (Spring profile `test`): JDK, sources and the same scanner tools as
# the worker. Only used by docker-compose.test.yml --profile it; never deployed.
FROM eclipse-temurin:25-jdk-noble AS it
RUN apt-get update \
    && apt-get install -y --no-install-recommends bash bsdextrautils dnsutils procps \
    && apt-get clean
COPY --from=testssl --exclude=.git /opt/testssl /opt/testssl
COPY --from=nuclei /usr/local/bin/nuclei /usr/local/bin/nuclei
COPY --from=nuclei-templates /opt/nuclei-templates /opt/nuclei-templates
COPY --from=retire /usr/local/bin/node /usr/local/bin/node
COPY --from=retire /usr/local/lib/node_modules/retire /usr/local/lib/node_modules/retire
RUN ln -s /opt/testssl/testssl.sh /usr/local/bin/testssl.sh \
    && ln -s /usr/local/lib/node_modules/retire/lib/cli.js /usr/local/bin/retire \
    && useradd --system --uid 10001 --create-home app \
    && mkdir /src && chown app:app /src
WORKDIR /src
COPY --chown=app .mvn .mvn
COPY --chown=app mvnw pom.xml ./
USER app
RUN ./mvnw -B -q dependency:go-offline
COPY --chown=app src src
ENTRYPOINT ["./mvnw", "-B", "test", "-Pjuice-shop"]
