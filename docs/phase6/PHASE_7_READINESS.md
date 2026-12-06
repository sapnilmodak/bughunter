# Phase 7 readiness

**Not ready to be assumed.** Phase 7 work that only needs the validation data model can start; anything needing the following must wait.

| Dependency | State |
|---|---|
| Phase 6 | PARTIAL (`PHASE_6_COMPLETION_REPORT.md`) |
| Phase 4D execution engine | MISSING |
| Phase 4F unified workspace | MISSING |
| Phase 5 agents | PARTIAL (Windows blocked) |
| Commercial SIEM / EDR integrations | BLOCKED (no instances) |
| Live AI model | not verified |

## Before production use
1. Rebuild the image from the updated `Dockerfile` and confirm pySigma and Suricata installed (the layer continues on failure).
2. Run Alembic to 047 on the target PostgreSQL after a backup.
3. Set a stable `CREDENTIAL_ENCRYPTION_KEY`, `OUTBOUND_ALLOWED_PRIVATE_NETWORKS`, and decide on `PURPLE_SCHEDULER_ENABLED`.
4. Configure an external evidence anchor / Object Lock storage.
5. Verify each connector against your own system with a read-only account.
6. Check the per-user rate limit against real use of the new screens.
7. Independent security review.
