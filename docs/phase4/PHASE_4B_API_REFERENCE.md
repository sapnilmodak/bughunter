# Phase 4B audit API

`GET /api/v1/campaigns/{cid}/audit-trail` uses the existing campaign read permission and workspace membership checks.

| Query parameter | Meaning |
| --- | --- |
| `workspace_id` | Required workspace identifier |
| `actor` | Exact actor ID filter |
| `event_type` | Exact recorded event type filter |
| `correlation_id` | Exact recorded correlation ID filter |
| `after_seq` | Exclusive sequence cursor. Defaults to zero. |
| `limit` | Optional page size from 1 to 500. Existing clients can omit it to retrieve all matching events. |

The response contains `events`, `integrity` and `next_after_seq`. Use the returned cursor with the same filters to fetch the next page. A null cursor means the result has no further matches. The server checks the entire campaign chain for every response, so filters do not hide integrity failures.

The Campaigns UI requests 50 entries per page. Its JSON download includes the workspace and campaign identifiers, applied filters, event records and server integrity result. A filtered page may omit links required for independent verification of the full chain.
