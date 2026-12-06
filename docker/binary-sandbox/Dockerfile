# Sandbox image for siorf/binary_analysis/sandbox/runner.py
#
#   docker build -t siorf/binary-sandbox:1 docker/binary-sandbox
#
# Contents: AFL++ and gdb. The runner adds all isolation at `docker run`
# time (no network, read-only rootfs, cap-drop ALL, resource limits); this
# image only provides the tools.
#
# Fuzzing mode is picked at run time and reported in every result:
#   * qemu      - coverage-guided fuzzing of uninstrumented binaries; needs
#                 afl-qemu-trace (e.g. BASE=aflplusplus/aflplusplus:stable,
#                 a ~1.9 GB image).
#   * non_instrumented - AFL++ -n mode: mutates inputs without coverage
#                 feedback. Works with the small default Debian image below,
#                 but finds fewer deep bugs.
#
# Pin BASE to a digest for reproducible builds.
ARG BASE=debian:bookworm-slim
FROM ${BASE}

RUN apt-get update \
 && (command -v afl-fuzz >/dev/null || apt-get install -y --no-install-recommends afl++) \
 && apt-get install -y --no-install-recommends gdb coreutils \
 && rm -rf /var/lib/apt/lists/* \
 && command -v afl-fuzz && command -v gdb

# Allow any --user uid to use /work and /tmp mounts.
RUN mkdir -p /work /target && chmod 1777 /work /tmp

WORKDIR /work

# Default to an unprivileged user. The runner still overrides this per run with
# `--user <uid>:<gid>` (runner.py), so behaviour there is unchanged.
USER 65534:65534
