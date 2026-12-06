# Known Limitations

Use this document in pilots and handoffs. It protects trust and keeps scope
clear.

## Product Limitations

- This is currently best positioned as a private deployment or managed pilot,
  not a fully self-serve SaaS.
- Some advanced modules are beta/experimental and require analyst review.
- False positives are possible, especially in heuristic SAST, secrets,
  business logic, and complex dynamic checks.
- Live exploit execution must be explicitly authorized and admin-gated.
- Large scans require tuning for rate limits, target stability, and scope.
- Customer-specific authentication flows may need configuration.

## Deployment Limitations

- Production deployments should use PostgreSQL, not SQLite.
- Multi-worker API mode should only be used with PostgreSQL.
- Backups and monitoring are customer/environment responsibilities unless a
  managed service agreement covers them.
- External intelligence feeds may require outbound network access.

## Module Limitations

- SAST is pattern-based plus contextual analysis; it is not a full semantic
  proof engine.
- SCA depends on supported manifests and package metadata.
- Container image OS-level package scanning may be limited by artifact format.
- CSPM live-cloud checks may require provider credentials and module support.
- Binary analysis does not replace manual reverse engineering for complex
  exploit development.
- Mobile analysis is static-first and may not cover every runtime behavior.

## Client Handling

For every pilot:

1. Include this document in the kickoff.
2. Mark beta modules in the statement of work.
3. Report measured false positives for the actual pilot scope.
4. Avoid broad claims beyond validated results.

