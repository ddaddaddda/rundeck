# syntax=docker/dockerfile:1.7
# =============================================================
# Rundeck with patched jsch-plugin: keyboard-interactive + TOTP
#
# Build (from project root):
#   docker build -f docker/ssh-totp/Dockerfile \
#                -t rundeck-ssh-totp:latest .
#
# Run:
#   docker run -d \
#     -p 4440:4440 \
#     -e RUNDECK_GRAILS_URL=http://localhost:4440 \
#     -v rundeck-data:/home/rundeck/server/data \
#     rundeck-ssh-totp:latest
# =============================================================

# =============================================================
# Stage 1: Build remco (config-template daemon)
# Pinned to the rundeck fork that includes CVE fixes.
# =============================================================
FROM golang:1.24.6 AS remco

ENV REMCO_COMMIT=777d12eaff303faa220f7686cdfa583a84f9bda4

RUN git clone https://github.com/rundeck/remco.git /tmp/remco \
 && cd /tmp/remco \
 && git checkout ${REMCO_COMMIT} \
 && GOTOOLCHAIN=auto go build -o /go/bin/remco ./cmd/remco

# =============================================================
# Stage 2: Build the Rundeck WAR from source
# The patched jsch-plugin is compiled in as part of the WAR.
# Gradle dependency cache is mounted to speed up rebuilds.
# =============================================================
FROM eclipse-temurin:17-jdk-jammy AS builder

WORKDIR /build

# Copy Gradle wrapper first (cheap layer, rarely changes)
COPY gradlew gradlew.properties* ./
COPY gradle/ gradle/

# Warm the wrapper download before the full source arrives
RUN --mount=type=cache,target=/root/.gradle \
    ./gradlew --version

# Copy all sources
COPY . .

# Build only the WAR, skip all tests
RUN --mount=type=cache,target=/root/.gradle \
    ./gradlew :rundeckapp:bootWar -x test \
              --no-daemon --parallel \
              --console=plain \
              -Dorg.gradle.jvmargs="-Xmx2g -XX:MaxMetaspaceSize=512m"

# Normalise the WAR filename to rundeck.war
RUN find rundeckapp/build/libs -maxdepth 1 -name '*.war' \
         -exec cp {} /tmp/rundeck.war \;

# =============================================================
# Stage 3: Runtime — mirrors docker/official but self-contained
# =============================================================
FROM ubuntu:22.04

ARG TARGETARCH=amd64
ARG JRE_VERSION=openjdk-17-jre-headless

ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=C.UTF-8
ENV LC_ALL=C.UTF-8

# Ensure bash is the default shell
RUN echo "dash dash/sh boolean false" | debconf-set-selections \
 && dpkg-reconfigure dash

# Runtime packages
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get -y --no-install-recommends install \
        acl curl gnupg2 ssh-client sudo \
        ${JRE_VERSION} uuid-runtime wget unzip \
 && apt-get clean \
 && rm -rf /var/lib/apt/lists/*

# Create the rundeck user (gid=0 for OpenShift compatibility)
RUN adduser --gid 0 --shell /bin/bash \
            --home /home/rundeck \
            --gecos "" --disabled-password rundeck \
 && chmod 0775 /home/rundeck \
 && passwd -d rundeck \
 && addgroup rundeck sudo \
 && chmod g+w /etc/passwd

# Install tini (init for containers)
ENV TINI_VERSION=0.19.0
RUN curl -fsSL "https://github.com/krallin/tini/releases/download/v${TINI_VERSION}/tini-${TARGETARCH}" \
         -o /tini \
 && curl -fsSL "https://github.com/krallin/tini/releases/download/v${TINI_VERSION}/tini-${TARGETARCH}.asc" \
         -o /tini.asc \
 && gpg --batch --keyserver hkp://keyserver.ubuntu.com:80 \
        --recv-keys 595E85A6B1B4779EA4DAAEC70B588DFF0527A9B7 \
 && gpg --batch --verify /tini.asc /tini \
 && chmod +x /tini \
 && rm /tini.asc

# Install remco
COPY --from=remco /go/bin/remco /usr/local/bin/remco

USER rundeck
WORKDIR /home/rundeck

# Install the WAR (--installonly expands it in-place)
COPY --chown=rundeck:root --from=builder /tmp/rundeck.war ./rundeck.war
RUN java -jar rundeck.war --installonly --basedir /home/rundeck

# Create standard Rundeck directories and set permissions
RUN mkdir -p container-plugins libext etc var/logs \
 && chmod -R 0775 container-plugins libext server user-assets etc var

# Copy runtime config files from the official image layout
COPY --chown=rundeck:root docker/official/remco /etc/remco
COPY --chown=rundeck:root docker/official/lib    docker-lib
COPY --chown=rundeck:root docker/official/etc    etc

VOLUME ["/home/rundeck/server/data"]
VOLUME ["/home/rundeck/var/logs"]

EXPOSE 4440

ENTRYPOINT ["/tini", "--", "docker-lib/entry.sh"]
