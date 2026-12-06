# Phase 4B audit architecture

```mermaid
flowchart LR
  UI["Campaigns audit panel"] --> API["Existing FastAPI campaign router"]
  API --> RBAC["Campaign read permission and workspace membership"]
  RBAC --> Log["Campaign event log scoped by workspace and campaign"]
  Log --> Verify["Full chain integrity check"]
  Verify --> Page["Filter and paginate"]
  Page --> UI
  UI --> Export["JSON download of the displayed page"]
```

The audit endpoint queries the existing event log in sequence order. The cursor uses the last matching sequence number and stays stable as later events are appended. The server verifies the full log on each request and rate-limits audit reads per authenticated user. The integrity check therefore scales with the size of the campaign log, even when the page size is small.

The exported page is an inspection artifact. It includes the server's integrity result and the chain head. Independent full-chain verification requires the complete sequence of events.
