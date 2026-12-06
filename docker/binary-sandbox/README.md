# Binary sandbox

Real execution of uploaded Linux x86-64 ELF binaries for
`POST /api/v1/binary-analysis/{id}/sandbox-fuzz`
(code: `siorf/binary_analysis/sandbox/`).

What a run does:

1. AFL++ feeds the program mutated inputs (stdin or a file argument) for the
   requested time. No recompilation is needed. The mode is chosen per image
   and reported in every result (`fuzz_mode`, `coverage_guided`):
   * `qemu`: coverage-guided. Needs `afl-qemu-trace`; build with
     `--build-arg BASE=aflplusplus/aflplusplus:stable` (~1.9 GB).
   * `non_instrumented`: AFL++ `-n`, no coverage feedback. This is the default
     small Debian image. It finds shallow bugs well but deep ones less often.
2. Every saved crashing input is replayed twice under gdb in a fresh
   container. Only when both replays stop with the same signal and the same
   top-of-stack hash does the crash become a **confirmed** finding. Otherwise
   it is reported as `needs_review` (intermittent).
3. Crashes are deduplicated by (signal, stack hash), keeping the smallest
   input. The input can be downloaded from the UI for local reproduction.

## Build the image

```sh
docker build -t siorf/binary-sandbox:1 docker/binary-sandbox
# reproducible: pin the base image by digest
docker build --build-arg BASE=aflplusplus/aflplusplus@sha256:<digest> -t siorf/binary-sandbox:1 docker/binary-sandbox
```

`GET /api/v1/binary-analysis/sandbox/status` reports whether the Docker daemon
and the image are reachable. The UI disables the button and shows the reason
when they are not.

## Isolation applied to every container

`--network none`, `--read-only` root filesystem with a 128 MB `/tmp` tmpfs,
`--cap-drop ALL` (gdb replays add only `SYS_PTRACE`), `no-new-privileges`,
memory / CPU / PID limits, `core=0`, a wall-clock timeout, the target mounted
read-only, and the API's own uid.

## Deployment: read before enabling

The API process must be able to run `docker`. Whatever can start containers
on a Docker daemon effectively has root on that daemon's host. So:

* Recommended: run the sandbox on a dedicated, disposable host or VM, with its
  own daemon, separate from the database and API hosts. Point the API at it
  with `DOCKER_HOST=ssh://...` or `tcp://` + TLS.
* If the API itself runs in a container and uses the host daemon, mount a
  work directory at the same path on both sides and set:
  ```
  SIORF_SANDBOX_WORK_ROOT=/var/lib/siorf/sandbox
  SIORF_SANDBOX_HOST_WORK_ROOT=/var/lib/siorf/sandbox
  ```

`docker-compose.prod.yml` deliberately does not mount the Docker socket into
the API container. Make that choice explicitly for your environment.

## Settings (env)

| Variable | Default |
|---|---|
| `SIORF_SANDBOX_IMAGE` | `siorf/binary-sandbox:1` |
| `SIORF_SANDBOX_MEMORY` / `SIORF_SANDBOX_CPUS` / `SIORF_SANDBOX_PIDS_LIMIT` | `1g` / `1` / `256` |
| `SIORF_SANDBOX_EXEC_TIMEOUT_MS` | `2000` (per execution; longer = hang) |
| `SIORF_SANDBOX_MAX_CRASHES_REPLAYED` | `50` |
| `SIORF_SANDBOX_MAX_JOBS` | `1` concurrent run per API process |

## Verified end to end

On the default image (Debian bookworm, AFL++ 4.04c, gdb 13.1, `non_instrumented`, 60 s per target):

| Target | Executions | Crashing inputs saved | Reported |
|---|---|---|---|
| program with a stack overflow and a divide-by-zero | ~27,800 | 20 | 2 confirmed: stack buffer overflow in `parse (vulnerable.c:17)`, SIGFPE at `vulnerable.c:15` |
| same program written safely | ~26,900 | 0 | nothing |

## Limits

* Only x86-64 Linux ELF executables. PE/Mach-O/ARM files are rejected with a reason.
* Programs that need network services, specific files, or GUI input will
  mostly exercise their error paths. Supply realistic sample inputs (seeds).
* No crash in the time budget does not prove the program is safe.
