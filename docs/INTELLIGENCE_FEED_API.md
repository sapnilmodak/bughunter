# Public advisory feed API

`GET /api/v1/feed-intel/advisories` requires the existing Exploit-DB read permission. This is a global view of public advisory summaries. Records with custom or unknown source provenance are excluded, including records merged from both public and custom sources.

| Query parameter | Default | Accepted values |
| --- | --- | --- |
| `limit` | 10 | 1 through 50 |
| `offset` | 0 | Nonnegative integer |
| `kev_only` | false | Boolean |

The response includes `items`, the filtered `total`, and `snapshot_at` as Unix seconds or null. Records are ordered by the newest available CVE publication, modification or KEV addition date, then by CVE ID. Items include CVE ID, source labels, KEV status, and available advisory metadata. Canonical CVE IDs appear once.

The existing `POST /api/v1/feed-intel/lookup` provides advisory details. Both endpoints resolve the normalized snapshot path from the feed manager configuration. The Red Team, Purple Team, and Agent Fleet pages use the same advisory component and API client.

The feed manager atomically publishes a normalized snapshot after all configured sources return successfully. If a source reports an error, the previous snapshot remains available and post-sync re-evaluation is skipped.

Manual sync requests may select custom URLs from the deployment configuration. Requests naming an unconfigured URL receive HTTP 422.

CISA and custom JSON downloads use the existing protected outbound HTTP client, which checks resolved addresses, refuses redirects, and caps JSON responses at 16 MiB.

`GET /api/v1/intelligence/advisories/{cve_id}/observations` requires intelligence read permission and workspace access. It returns findings with an exact CVE reference from the selected workspace, ordered by most recent observation. The default page size is 20. Each result carries the recorded verification state and confidence. Red Team and Purple Team show these results in their advisory panels.

`GET /api/v1/intelligence/advisories/{cve_id}/public-references` requires Exploit-DB read permission. It joins the exact CVE ID against the existing public Exploit-DB index and returns EDB ID, title, platform and publication date. The endpoint accepts `limit` from 1 to 100 and a nonnegative `offset`. Reference availability conveys publication metadata. Workspace findings carry their own verification state.

`GET /api/v1/agents/{id}/relevant-intelligence` requires agent read and intelligence read permissions, workspace membership and visibility of the agent's campaign. It returns paged CVE references from existing findings for the agent's registered asset. The Agent Fleet drawer shows the recorded verification state for each finding.

`GET /api/v1/agents/{id}/compatible-validations` checks the two built-in local diagnostics, agent self-test and operating-system inventory, at version 1.0.0. It requires agent operate permission, workspace membership and campaign access. It reuses the agent certificate, campaign, scope, platform, signed capability, policy, and testing-window checks. The result includes applicable policy limits or a reason a diagnostic is unavailable. The check reads current state and creates no tasks.

`POST /api/v1/binary-analysis/{id}/static-evidence?workspace_id=…` publishes a JSON summary of completed, stored binary metadata to the selected workspace's Evidence Vault. It requires scan read and evidence write permissions and an owned analysis or administrator access. The response provides the evidence identifier, evidence digest and summary. The source digest, when present, is the recorded upload SHA-256. Evidence Vault independently verifies the generated summary's bytes.

`POST /api/v1/feed-intel/advisory-range-check` requires Exploit-DB read permission. It accepts a CVE ID, a CPE 2.3 product prefix and a dotted numeric version. It returns supported NVD criterion matches as candidates. Complex CPE qualifiers and nonnumeric versions are outside this comparator's scope. Full NVD configuration applicability requires separate review. Existing snapshots need an NVD resync to capture the exclusive lower-bound field used by this endpoint.

`POST /api/v1/purple-team/rules/{rule_id}/cve-mappings` records an analyst link or unlink for an exact CVE ID, using the existing detection rule history. It requires Purple Team write permission and workspace access. `GET /api/v1/purple-team/intelligence/detection-mappings` lists current links for a CVE and workspace, with pagination, under Purple Team read permission. The advisory panel shows mapped and current rule versions so analysts can review changes. Coverage continues to depend on validation evidence.
