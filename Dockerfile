# Stages:
#   app (default, last)  the API / worker image
#   sandbox-runner       isolated CodeQL / PoC runner: extra language toolchains and
#                        NO application source (docs/sandbox-runners.md)
ARG NODE_IMAGE=node:22-bookworm-slim
ARG GO_IMAGE=golang:1.26-bookworm
ARG DOTNET_IMAGE=mcr.microsoft.com/dotnet/sdk:10.0
FROM ${NODE_IMAGE} AS node-dist
FROM ${GO_IMAGE} AS go-dist
FROM ${DOTNET_IMAGE} AS dotnet-dist

FROM python:3.11-slim AS base

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# The upstream deb.debian.org CDN edge intermittently returns 400 on
# individual package fetches under a large single-transaction apt-get
# (unrelated to this image's package list); retry the whole install a few
# times before giving up.
RUN apt-get update && \
    ( for i in 1 2 3 4 5; do \
        apt-get install -y --no-install-recommends \
          afl++ \
          binwalk \
          binutils \
          bsdextrautils \
          build-essential \
          clang \
          curl \
          fdisk \
          gdb \
          git \
          gzip \
          hexedit \
          iputils-ping \
          kpartx \
          libmagic1 \
          libpq-dev \
          llvm \
          mtd-utils \
          p7zip-full \
          patchelf \
          postgresql-client \
          qemu-user-static \
          ruby \
          php-cli \
          squashfs-tools \
          sleuthkit \
          tar \
          unar \
          unzip \
          util-linux \
          vim-common \
          xxd \
          xz-utils \
        && break || { echo "apt-get install failed, retrying ($i/5)..."; sleep 5; apt-get update; }; \
      done ) \
    && rm -rf /var/lib/apt/lists/*

# The binwalk CLI is the Debian package installed above. The PyPI "binwalk" 2.1.0
# package must not be installed: its script lands in /usr/local/bin, shadows
# /usr/bin/binwalk and fails with "No module named 'binwalk.core'".
# INSTALL_DEV_DEPS=true adds the test tools (for images used to run the tests).
ARG INSTALL_DEV_DEPS=false
COPY requirements.txt requirements-dev.txt ./
RUN pip install --upgrade pip \
    && pip install --only-binary=lxml,xmlsec -r requirements.txt \
    && python -c "import lxml.etree, xmlsec; from onelogin.saml2.auth import OneLogin_Saml2_Auth" \
    && pip install --disable-pip-version-check lief==1.0.0 python-magic==0.4.27 pyelftools==0.30 lzallright==0.3.0 \
    && pip install --disable-pip-version-check ubi-reader==0.8.5 \
    && pip install --disable-pip-version-check bcrypt==4.0.1 cryptography==41.0.7 zstandard==0.22.0 \
    && if [ "$INSTALL_DEV_DEPS" = "true" ]; then pip install -r requirements-dev.txt; fi

# ---- Proven third-party scanners, baked into the image so they run out of
# the box with nothing to install at deploy time ----
#   gitleaks   : secrets scanner, embedded ruleset + native git-history walk
#                (wired into siorf/secrets_scan via gitleaks_adapter.py)
#   trufflehog : secrets scanner with live verification (CLI available)
#   CodeQL     : interprocedural dataflow/taint SAST; bundle includes the CLI
#                AND precompiled query packs (wired via sast/codeql_adapter.py)
#   Semgrep    : pip-installed via requirements.txt; its registry rulesets are
#                pre-fetched below so the SAST pass works with no network at
#                scan time (siorf/sast/semgrep_adapter.py).
ARG GITLEAKS_VERSION=8.30.1
ARG TRUFFLEHOG_VERSION=3.99.8
ARG CODEQL_BUNDLE=codeql-bundle-v2.27.4
# Docker CLI only (no daemon) - lets siorf/binary_analysis/sandbox/runner.py
# talk to the Docker daemon via the host socket, which the opt-in overlay
# docker-compose.sandbox.yml bind-mounts into this container. entrypoint.sh adapts the service user into
# that socket's group at container start (the host's docker GID varies).
ARG DOCKER_CLI_VERSION=27.3.1
RUN set -eux; \
    curl -fsSL --retry 3 --retry-delay 2 \
      "https://download.docker.com/linux/static/stable/x86_64/docker-${DOCKER_CLI_VERSION}.tgz" -o /tmp/docker-cli.tgz; \
    tar -xzf /tmp/docker-cli.tgz -C /tmp docker/docker; \
    mv /tmp/docker/docker /usr/local/bin/docker; chmod +x /usr/local/bin/docker; \
    rm -rf /tmp/docker-cli.tgz /tmp/docker; docker --version
RUN set -eux; \
    curl -fsSL --retry 3 --retry-delay 2 \
      "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" -o /tmp/gitleaks.tgz; \
    tar -xzf /tmp/gitleaks.tgz -C /usr/local/bin gitleaks; \
    chmod +x /usr/local/bin/gitleaks; rm /tmp/gitleaks.tgz; gitleaks version; \
    curl -fsSL --retry 3 --retry-delay 2 \
      "https://github.com/trufflesecurity/trufflehog/releases/download/v${TRUFFLEHOG_VERSION}/trufflehog_${TRUFFLEHOG_VERSION}_linux_amd64.tar.gz" -o /tmp/th.tgz; \
    tar -xzf /tmp/th.tgz -C /usr/local/bin trufflehog; \
    chmod +x /usr/local/bin/trufflehog; rm /tmp/th.tgz; trufflehog --version 2>/dev/null || true; \
    curl -fsSL --retry 3 --retry-delay 2 \
      "https://github.com/github/codeql-action/releases/download/${CODEQL_BUNDLE}/codeql-bundle-linux64.tar.gz" -o /tmp/codeql.tgz; \
    mkdir -p /opt; tar -xzf /tmp/codeql.tgz -C /opt; rm /tmp/codeql.tgz; \
    ln -sf /opt/codeql/codeql /usr/local/bin/codeql; \
    codeql version --format=terse
ENV PATH="/opt/codeql:${PATH}"

# ---- Live infrastructure-assessment tools (workspace SSH / nginx / TLS) ----
#   ssh-audit : SSH server algorithm + hardening audit over the wire
#   gixy-ng   : nginx config dataflow linter (SSRF, header, alias traversal)
#   nmap      : service/port + ssl-enum-ciphers / ssh2-enum-algos NSE scripts
#   testssl.sh: deep TLS/certificate assessment script
# These back the static sshd_config/nginx linters' PoC commands and enable
# an authorized live assessment of the shared AI-workspace front end.
RUN set -eux; \
    apt-get update && apt-get install -y --no-install-recommends nmap bsdmainutils dnsutils && rm -rf /var/lib/apt/lists/*; \
    pip install --disable-pip-version-check ssh-audit==3.9.0 gixy-ng==0.2.64; \
    curl -fsSL --retry 3 --retry-delay 2 \
      "https://raw.githubusercontent.com/testssl/testssl.sh/v3.2.1/testssl.sh" -o /usr/local/bin/testssl.sh; \
    chmod +x /usr/local/bin/testssl.sh; \
    ssh-audit --help >/dev/null 2>&1 || true; gixy --help >/dev/null 2>&1 || true; nmap --version | head -1

# ---- World-class web + mobile + binary engines, baked in ----
#   nuclei    : 9000+ maintained web vuln/misconfig/CVE templates (ProjectDiscovery)
#   httpx     : fast HTTP probing/crawl companion
#   sqlmap    : deep SQL-injection with tamper/WAF-bypass
#   jadx      : Android DEX -> Java decompiler (mobile deep analysis)
#   apktool   : APK resource/smali/AndroidManifest extraction
#   radare2   : fast binary disassembly/analysis
#   yara      : malware/indicator rules
# Every version is pinned and any failed download/install fails the build, so a
# network blip can never ship an image that silently lacks a scanner.
ARG SQLMAP_COMMIT=c9fbd7a34c5df37fcf10f153fd8eb9d04d35b7f1
ARG APKTOOL_VERSION=2.10.0
ARG APKTOOL_JAR_SHA256=c0350abbab5314248dfe2ee0c907def4edd14f6faef1f5d372d3d4abd28f0431
ARG APKTOOL_SCRIPT_COMMIT=f25af7895cef1f24bf5bcac2a1694520df51b175
ARG APKTOOL_SCRIPT_SHA256=a851371023c43ca9b9a30218f87f9fd536304283de7b85447183ae811dfd033c
RUN set -eu; \
    ok=0; for i in 1 2 3; do apt-get update && apt-get install -y --no-install-recommends unzip git && { ok=1; break; } || { echo "apt base retry ($i)"; sleep 4; }; done; \
    [ "$ok" = 1 ]; rm -rf /var/lib/apt/lists/*; \
    curl -fsSL --retry 4 --retry-delay 3 "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13%2B9/OpenJDK21U-jdk_x64_linux_hotspot_21.0.13_9.tar.gz" -o /tmp/jdk.tgz; \
    mkdir -p /opt/jre; tar -xzf /tmp/jdk.tgz -C /opt/jre --strip-components=1; rm -f /tmp/jdk.tgz; \
    ln -sf /opt/jre/bin/java /usr/local/bin/java; java -version; \
    curl -fsSL --retry 4 --retry-delay 3 "https://github.com/radareorg/radare2/releases/download/6.2.6/radare2_6.2.6_amd64.deb" -o /tmp/r2.deb; \
    dpkg -i /tmp/r2.deb; rm -f /tmp/r2.deb; r2 -version; \
    curl -fsSL --retry 3 --retry-delay 2 "https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_linux_amd64.zip" -o /tmp/nuclei.zip; \
    unzip -o /tmp/nuclei.zip -d /usr/local/bin nuclei; chmod +x /usr/local/bin/nuclei; rm -f /tmp/nuclei.zip; nuclei -version; \
    curl -fsSL --retry 3 --retry-delay 2 "https://github.com/projectdiscovery/httpx/releases/download/v1.12.0/httpx_1.12.0_linux_amd64.zip" -o /tmp/httpx.zip; \
    unzip -o /tmp/httpx.zip -d /usr/local/bin httpx; chmod +x /usr/local/bin/httpx; rm -f /tmp/httpx.zip; \
    git init -q /opt/sqlmap; \
    git -C /opt/sqlmap fetch -q --depth 1 https://github.com/sqlmapproject/sqlmap.git "${SQLMAP_COMMIT}"; \
    git -C /opt/sqlmap checkout -q FETCH_HEAD; \
    ln -sf /opt/sqlmap/sqlmap.py /usr/local/bin/sqlmap; chmod +x /opt/sqlmap/sqlmap.py; sqlmap --version; \
    curl -fsSL --retry 3 --retry-delay 2 "https://github.com/skylot/jadx/releases/download/v1.5.6/jadx-1.5.6.zip" -o /tmp/jadx.zip; \
    mkdir -p /opt/jadx; unzip -o /tmp/jadx.zip -d /opt/jadx; chmod +x /opt/jadx/bin/jadx; \
    ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx; rm -f /tmp/jadx.zip; \
    curl -fsSL --retry 3 --retry-delay 2 "https://github.com/iBotPeaches/Apktool/releases/download/v${APKTOOL_VERSION}/apktool_${APKTOOL_VERSION}.jar" -o /usr/local/bin/apktool.jar; \
    curl -fsSL --retry 3 --retry-delay 2 "https://raw.githubusercontent.com/iBotPeaches/Apktool/${APKTOOL_SCRIPT_COMMIT}/scripts/linux/apktool" -o /usr/local/bin/apktool; \
    printf '%s  %s\n' "${APKTOOL_JAR_SHA256}" /usr/local/bin/apktool.jar "${APKTOOL_SCRIPT_SHA256}" /usr/local/bin/apktool | sha256sum -c -; \
    chmod +x /usr/local/bin/apktool; \
    pip install --disable-pip-version-check yara-python==4.5.4
ENV JAVA_HOME="/opt/jre" PATH="/opt/jre/bin:${PATH}"

# ---- Detection engineering engines (purple team) ----
#   pySigma + OpenSearch backend (pyparsing is held below 3.2 for mitmproxy) and Suricata for offline rule validation against captures.
#   A failed install fails the build.
RUN pip install --disable-pip-version-check "pyparsing<3.2" "pysigma==0.11.23" "pysigma-backend-opensearch==1.0.3" \
    && apt-get update && apt-get install -y --no-install-recommends suricata && rm -rf /var/lib/apt/lists/* && chmod a+rX -R /etc/suricata

# ---- Deep reverse-engineering engines (Phase B) ----
#   Ghidra (~570MB) + angr (heavy pip). Adapters are already wired in
#   siorf/binary_analysis/adapters/external_tools.py and degrade gracefully
#   (available=false) when the tools are absent.
#   DEFERRED: on this host Docker Desktop crashes under the combined heavy
#   download+extract load, so this layer is gated behind ARG INSTALL_HEAVY_RE.
#   Enable on a stable Docker host with:
#     docker compose build --build-arg INSTALL_HEAVY_RE=true api
ARG INSTALL_HEAVY_RE=false
#   Asking for the layer and not getting it fails the build. angr is not yet
#   version-pinned (no built image to take the version from): pass
#   --build-arg ANGR_SPEC=angr==X.Y.Z to pin it.
ARG ANGR_SPEC=angr
RUN set -eu; \
    if [ "${INSTALL_HEAVY_RE}" = "true" ]; then \
      curl -fsSL --retry 4 --retry-delay 5 \
        "https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip" -o /tmp/ghidra.zip; \
      mkdir -p /opt; unzip -q -o /tmp/ghidra.zip -d /opt; rm -f /tmp/ghidra.zip; \
      GHDIR="$(find /opt -maxdepth 1 -type d -name 'ghidra_*_PUBLIC' | head -1)"; \
      [ -n "$GHDIR" ]; ln -sfn "$GHDIR" /opt/ghidra; \
      ln -sf /opt/ghidra/support/analyzeHeadless /usr/local/bin/analyzeHeadless; \
      pip install --disable-pip-version-check "${ANGR_SPEC}"; \
    else echo "Phase-B RE engines (Ghidra/angr) deferred (INSTALL_HEAVY_RE=false)"; fi
ENV GHIDRA_INSTALL_DIR="/opt/ghidra"

# Pre-fetch Semgrep registry rulesets to local files so the SAST pass works
# offline (air-gapped) at scan time. Non-fatal if the fetch fails here - the
# engine falls back to the bundled rule / registry at runtime.
RUN mkdir -p /opt/semgrep-rules && \
    ( curl -fsSL --retry 3 "https://semgrep.dev/c/p/security-audit" -o /opt/semgrep-rules/security-audit.yml && \
      curl -fsSL --retry 3 "https://semgrep.dev/c/p/owasp-top-ten" -o /opt/semgrep-rules/owasp-top-ten.yml && \
      curl -fsSL --retry 3 "https://semgrep.dev/c/p/secrets" -o /opt/semgrep-rules/secrets.yml ) || \
    echo "WARN: semgrep rule prefetch failed; falling back to registry/builtin at runtime"

# Install browsers to a shared, world-readable path (not root's ~/.cache) so the
# non-root runtime user created below can launch them.
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

# playwright is pip-installed above via requirements.txt, but the Python
# package alone does not include a browser binary - without this, every
# Playwright-dependent feature (DOM-XSS verification, screenshot capture,
# business-logic journey replay, and the browser-based discovery crawler)
# silently degrades/no-ops at runtime. Chromium needs a set of OS-level
# libraries (fonts, X11/graphics libs) that `playwright install --with-deps`
# would normally pull in, but its distro-detection doesn't recognize this
# base image's OS release (Debian trixie) and falls back to Ubuntu 20.04
# package names that don't exist in trixie's repos (e.g. ttf-unifont) -
# so the equivalent packages are installed explicitly here instead, then
# `playwright install chromium` only fetches the browser binary itself.
RUN apt-get update && \
    ( for i in 1 2 3 4 5; do \
        apt-get install -y --no-install-recommends \
          fonts-unifont \
          fonts-liberation \
          libnss3 \
          libnspr4 \
          libatk1.0-0 \
          libatk-bridge2.0-0 \
          libcups2 \
          libdrm2 \
          libdbus-1-3 \
          libxcomposite1 \
          libxdamage1 \
          libxfixes3 \
          libxrandr2 \
          libgbm1 \
          libxkbcommon0 \
          libasound2 \
          libatspi2.0-0 \
          libpango-1.0-0 \
          libcairo2 \
          libx11-6 \
          libxext6 \
        && break || { echo "apt-get install failed, retrying ($i/5)..."; sleep 5; apt-get update; }; \
      done ) \
    && rm -rf /var/lib/apt/lists/* \
    && playwright install chromium

# CodeQL as the unprivileged user: some files in the bundle (precompiled queries) are
# root-only, so analysis recompiled them and ran out of memory. Node.js is required
# by the JavaScript/TypeScript extractor.
RUN find /opt/codeql ! -type l ! -perm -o+r -exec chmod a+rX {} + \
    && [ -z "$(find /opt/codeql ! -type l ! -perm -o+r -print -quit)" ]
COPY --from=node-dist /usr/local/bin/node /usr/local/bin/node
RUN node --version

# Unprivileged service user (uid 10001), shared by both final stages. The sandbox
# directories are mount points for the runner exchange volumes.
RUN groupadd --system --gid 10001 anaveshak \
    && useradd --system --uid 10001 --gid anaveshak --create-home --home-dir /home/anaveshak --shell /usr/sbin/nologin anaveshak \
    && for d in /var/lib/siorf-sandbox/codeql/inbox /var/lib/siorf-sandbox/codeql/outbox \
                /var/lib/siorf-sandbox/poc/inbox /var/lib/siorf-sandbox/poc/outbox \
                /exchange/inbox /exchange/outbox /work; do \
         mkdir -p "$d" && chown anaveshak:anaveshak "$d" && chmod 0700 "$d"; \
       done

# ---- Isolated runner: builds uploaded projects for CodeQL and runs PoC scripts ----
# Holds the compiler toolchains and ONLY the standard-library runner package: no
# application source, no configuration. Started by compose without network
# (codeql-runner) or on an internal network behind the egress proxy (poc-runner).
FROM base AS sandbox-runner
ARG MAVEN_VERSION=3.9.11
ARG MAVEN_SHA512=bcfe4fe305c962ace56ac7b5fc7a08b87d5abd8b7e89027ab251069faebee516b0ded8961445d6d91ec1985dfe30f8153268843c89aa392733d1a3ec956c9978
ARG GRADLE_VERSION=8.14.3
ARG GRADLE_SHA256=bd71102213493060956ec229d946beee57158dbd89d0e62b91bca0fa2c5f3531
RUN apt-get update \
    && ( for i in 1 2 3 4 5; do \
           apt-get install -y --no-install-recommends cmake pkg-config libicu-dev && break \
             || { sleep 5; apt-get update; }; \
         done ) \
    && command -v cmake && rm -rf /var/lib/apt/lists/*
COPY --from=go-dist /usr/local/go /usr/local/go
COPY --from=dotnet-dist /usr/share/dotnet /usr/share/dotnet
RUN set -eu; \
    curl -fsSL --retry 4 --retry-delay 3 \
      "https://archive.apache.org/dist/maven/maven-3/${MAVEN_VERSION}/binaries/apache-maven-${MAVEN_VERSION}-bin.tar.gz" -o /tmp/maven.tgz; \
    curl -fsSL --retry 4 --retry-delay 3 \
      "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip" -o /tmp/gradle.zip; \
    echo "${MAVEN_SHA512}  /tmp/maven.tgz" | sha512sum -c -; \
    echo "${GRADLE_SHA256}  /tmp/gradle.zip" | sha256sum -c -; \
    tar -xzf /tmp/maven.tgz -C /opt; unzip -q /tmp/gradle.zip -d /opt; rm -f /tmp/maven.tgz /tmp/gradle.zip; \
    ln -s "/opt/apache-maven-${MAVEN_VERSION}/bin/mvn" /usr/local/bin/mvn; \
    ln -s "/opt/gradle-${GRADLE_VERSION}/bin/gradle" /usr/local/bin/gradle; \
    ln -s /usr/local/go/bin/go /usr/local/bin/go; ln -s /usr/share/dotnet/dotnet /usr/local/bin/dotnet
ENV DOTNET_ROOT=/usr/share/dotnet DOTNET_CLI_TELEMETRY_OPTOUT=1 GOTOOLCHAIN=local \
    HOME=/home/anaveshak
COPY siorf/sandbox_runner /usr/local/lib/python3.11/site-packages/sandbox_runner
RUN chmod -R a+rX /usr/local/lib/python3.11/site-packages/sandbox_runner \
    && java -version && javac -version && mvn --version && gradle --version && go version && dotnet --list-sdks
WORKDIR /work
USER 10001:10001
ENTRYPOINT ["python", "-I", "-m", "sandbox_runner.worker"]

# ---- API / worker image (default target) ----
FROM base AS app
COPY . .

# Unprivileged service user (uid 10001). It gets a real HOME (scanner caches such as nuclei
# templates and CodeQL/semgrep state), ownership of only the paths the app writes to, and
# /app itself (non-recursive) so the SQLite dev default `siorf.db` can be created.
#
# The image deliberately has no static `USER` instruction: entrypoint.sh starts as root
# only to chown mounted volumes, then drops to this user with setpriv before running
# migrations/bootstrap/uvicorn. No manual `chown` of ./logs or storage is needed, and the
# application process is never root. `docker run --user 10001` also works (prelude skipped).
RUN mkdir -p /app/storage/uploads /app/logs \
    && chmod +x /app/entrypoint.sh \
    && chmod -R a+rX /ms-playwright \
    && chown anaveshak:anaveshak /app \
    && chown -R anaveshak:anaveshak /app/storage /app/logs \
    && command -v setpriv >/dev/null   # entrypoint.sh relies on util-linux setpriv; fail the build if absent

EXPOSE 8000

ENTRYPOINT ["/app/entrypoint.sh"]
