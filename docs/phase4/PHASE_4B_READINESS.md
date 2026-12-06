# Phase 4B readiness

The campaign audit trail is available through the existing Campaigns screen. Phase 4B as specified has not reached its end-to-end acceptance criteria.

| Dependency | Status | Repository evidence |
| --- | --- | --- |
| Frontend | VERIFIED_READY for compilation | Next.js React dashboard, shared console components, React Query and the authenticated API client. The frontend TypeScript check passed. |
| SQLite and schema migrations | VERIFIED_READY for a clean install | The backend uses parameterized SQL through the storage adapter. Alembic upgraded a disposable SQLite database through revision 034. |
| PostgreSQL | PARTIAL | A separate database adapter and PostgreSQL trigger definitions exist. A disposable PostgreSQL instance was unavailable for this verification. |
| API authentication and workspace isolation | PARTIAL | The campaign router uses authenticated platform permissions and checks workspace membership. The focused audit service test verified cross-workspace denial. The HTTP suite could not load on this host. |
| Phase 4A governance | PARTIAL | Campaign lifecycle, scope, rules of engagement, approvals, expiration and suspension are present in the campaign service. The existing agent enrollment and session records have workspace and agent keys. Their schema has no campaign or registered-asset association. Campaign suspension therefore has no verified effect on those records. |
| Agent inventory and identity | PARTIAL | The existing campaign package has enrollment tokens, certificates, an inventory and signed heartbeat handling. The full campaign tests stopped during dependency import. |
| Certificate handling | PARTIAL | Agent certificate issuance uses a software CA on the application host. The heartbeat gateway verifies proof of possession at the application layer. Production mTLS, external CA integration and certificate lifecycle acceptance tests have not been verified. |
| Controller and endpoint registries | MISSING | The campaign schema has no controller or communication endpoint registry. |
| Audit | VERIFIED_READY at the service layer | A fresh SQLite test validated filtering, cursor order, workspace boundaries and full-chain integrity. The database schema includes append-only triggers for campaign events. |
| Events and background processing | PARTIAL | The platform starts an Intelligence Core outbox consumer. Phase 4B controller health, enrollment expiration and revocation reconciliation workers are absent. |
| Monitoring | PARTIAL | Platform status and Prometheus metrics exist. Phase 4B controller and endpoint metrics are absent. |
| Full campaign API and integration test execution | BLOCKED | Windows application control prevented native cryptography dependencies from loading in both the project virtual environment and system Python. |

The audit flow runs from **Campaigns → Timeline & replay → Audit trail** through the existing authenticated campaign router to the workspace-scoped campaign event log. Each query verifies the entire campaign hash chain before applying the requested filters. Downloads contain the displayed page, filter values and the server's integrity result.
