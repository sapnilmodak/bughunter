# Durable scan queue and workers

Scan starts are written to the `scan_queue_jobs` table (alembic revisions
`067_durable_scan_queue`, `070_queue_expansion` and `071_poc_confirmations`) and executed by workers. PostgreSQL claims use
`FOR UPDATE SKIP LOCKED`; SQLite is supported for a single node only.

## Deployment modes

| Mode | How |
| --- | --- |
| Single container (default) | Nothing to change. The API process runs an embedded worker. |
| Dedicated workers | `SIORF_QUEUE_EMBEDDED_WORKER=false docker compose --profile workers up -d --scale worker=2` |
| Worker outside compose | `python -m siorf.durable_queue.worker` with the same database, secrets and storage as the API |
| Queue off | `SIORF_QUEUE_ENABLED=false` restores in-process background tasks |

With the embedded worker off and no worker running, scans stay queued.

## Settings

| Variable | Default | Meaning |
| --- | --- | --- |
| `SIORF_QUEUE_ENABLED` | `true` | Use the queue |
| `SIORF_QUEUE_EMBEDDED_WORKER` | `true` | API process executes jobs |
| `SIORF_QUEUE_CONCURRENCY` | `SIORF_MAX_CONCURRENT`, else 8 | Jobs per worker process (not a cluster-wide cap) |
| `SIORF_QUEUE_LEASE_SECONDS` | `120` | A job whose worker is silent this long is recovered |
| `SIORF_QUEUE_MAX_ATTEMPTS` | `2` | Total runs, including re-runs after a crash |

## Behaviour

- Jobs that only analyse stored input or refresh platform data are delivered
  at-least-once: after a crash they start again from the beginning
  (`SIORF_QUEUE_MAX_ATTEMPTS`).
- Jobs that send traffic or execute something are never repeated on their own.
  A crash, a lost lease or a worker shutdown (including a deploy) closes them as
  `interrupted`; a person starts them again. This covers web scans with any
  profile other than `passive`, recon, ASM, network discovery, SaaS URL
  discovery, scanner modules that contact a target (and `secret-validator`),
  purple-team phases and sandbox fuzzing.
- Authorization is checked again when a job executes: account still active and
  still holding the permission, workspace membership, Authorized Targets,
  campaign (without counting against its start rate) and the instance kill
  switches. A platform-launched web scan with no owner is checked against
  Authorized Targets when it runs again. A refused job fails with the reason and
  is not retried. Plan quota is not checked again.
- Pause is not a checkpoint. Pausing a web scan stops it; resuming runs it from
  the beginning and sends its traffic again, after the same checks. Binary
  analysis pause holds at the next stage boundary and keeps its worker slot.
- Cancel and pause work from any API process through flags in the queue table
  and take effect within one heartbeat (about 5 seconds). Deleting a job's record
  cancels it. `GET /api/v1/queue/jobs/{kind}/{id}` and `POST .../cancel` serve
  the job's owner and administrators (SAST, SCA, secrets, CSPM and container
  jobs record no owner: administrators only). Web scans use the `/scans` routes.
- Cancelling cannot stop work already handed to a thread (sandbox fuzzing runs in
  its container until its duration ends; the SAST pass of a code audit finishes);
  the result is discarded.
- Maintenance loops (campaigns, schedules, continuous scan, evidence, fleet,
  validation, red-team ops, intelligence events, ML trainer, audit anomaly,
  Exploit-DB sync, purple scheduler) and the out-of-band callback listeners run
  only in the API process holding the leader lease (`scan_queue_leaders`);
  another API process takes over within about 40 seconds if it dies. With several
  API containers, route callback ports to whichever one leads. Other processes
  read the listener status from the database.
- Live WebSocket updates are relayed between processes with PostgreSQL
  `LISTEN/NOTIFY`; each process applies its own subscription and ownership
  checks. Delivery is best effort. SQLite stays single process.
- Failed-login and MFA lockouts are counted in the database, shared by all API
  processes.
- Queued uploads and job arguments are stored in the database until the job
  closes. A repository token is stored encrypted.
- Dedicated workers need the same database, secrets, configuration and storage
  volume as the API. Sandbox fuzzing also needs the sandbox itself: it runs only
  on a worker that can reach it.

## PoC confirmation tokens

The preview's `confirm_token` is stored (hashed) in `poc_confirmations`: any
process can redeem it once, before it expires (`POC_CONFIRM_TOKEN_TTL_SECONDS`,
default 300, which includes time spent queued), only for the user who previewed
and only while the script is unchanged. It is not tied to a target; the target
is authorized when the script is about to run. An interrupted `exploit_poc` phase
needs a new preview. A script already started cannot be stopped by cancel or by
a worker crash and ends at its own timeout. Workers need `POC_EXECUTION_ENABLED`
and the PoC sandbox configuration.

## Queued

Web scans; SAST, SCA, secrets and CSPM uploads; container, mobile, code audit,
repository review, recon, ASM, network discovery, binary analysis, sandbox
fuzzing, SaaS intake discovery, intelligence ingestion, scanner-module runs
(including SSDLC and scheduled ones), automated purple-team phases (`recon`,
`exposed_service`, `exploit_poc`), scheduled network discovery, exports and bulk exports, CVE template
generation, and feed/Exploit-DB re-evaluation.

## Still in-process (lost if that process stops)

- Scan pipelines (they run their scanners inside the pipeline process).
- Finding report imports, identity intelligence tasks (marked failed when stale),
  platform audit runs, Intruder and proxy tools, webhook delivery.
- Requests that do their work before answering (authorization diffing, PoC
  execution, direct disassembly and fuzzing) are not background jobs.
- The OIDC sign-in state is per process.

## Known limits

- Progress inside a bulk export is visible only once it finishes.
- A job whose record update fails during recovery is left for the module's own
  stale-record handling.
