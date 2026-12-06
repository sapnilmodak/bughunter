# Sandbox image for siorf/purpleops/execution/engine.py (Phase 6 / 4D).
#
#   docker build -t siorf/purple-execution-sandbox:1 -f docker/purple-execution-sandbox/Dockerfile .
#
# (built from the repository root so it can COPY the two real source files it runs - see below)
#
# Deliberately minimal: this image contains ONLY the reviewed platform adapter code it is
# allowed to run (siorf/validation/adapters.py, which touches the network for exactly two
# adapters: tls-configuration-check, http-security-headers-check) plus the one third-party
# library that code needs (cryptography, for TLS certificate parsing). It does NOT contain the
# rest of the siorf package, a shell's worth of utilities, or anything able to accept new code
# at run time - the entrypoint is fixed and the root filesystem is mounted read-only by the
# engine that launches this image (see docker_run_prefix() in engine.py: no network beyond the
# default bridge, read-only rootfs, cap-drop ALL, no-new-privileges, memory/CPU/PID limits, a
# wall-clock timeout, and a non-root user).
FROM python:3.11-slim

WORKDIR /app
RUN pip install --no-cache-dir --disable-pip-version-check "cryptography>=41,<44"

# Only the two files the sandboxed adapters need - see siorf/validation/adapters.py's own
# docstring and docker/purple-execution-sandbox/Dockerfile's comment above for why nothing
# else from the siorf package is copied in.
COPY siorf/__init__.py ./siorf/__init__.py
COPY siorf/validation/__init__.py ./siorf/validation/__init__.py
COPY siorf/validation/adapters.py ./siorf/validation/adapters.py
COPY docker/purple-execution-sandbox/run_module.py ./run_module.py

RUN useradd -u 65532 -M -s /usr/sbin/nologin runner \
 && mkdir -p /job /work && chmod 555 /job && chmod 1777 /work

ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# The engine still overrides this per run with `--user <uid>:<gid>` (engine.py), so behaviour
# there is unchanged; this is only the image's own default when run without that flag.
USER 65532:65532

ENTRYPOINT ["python", "/app/run_module.py"]
