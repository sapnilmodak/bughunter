# Benign validation fixtures

The Payloads Library offers a fixture generator to users with evidence write permission. It saves each generated fixture in the selected workspace's Evidence Vault and shows the evidence ID, SHA-256 and a download of the exact stored bytes.

`POST /api/v1/security-artifacts/validation-fixtures/generate?workspace_id=…` accepts a fixture kind, test objective and expected detection outcome (`match` or `no_match`). Optional inputs include CVE, ATT&CK technique, platform and architecture. Campaign ID is available through the API. Output formats are JSON and single-record JSON Lines.

Supported kinds are authentication, process, network, cloud audit, marker, API input, protocol record, positive detection fixture and negative detection fixture. The generator uses fixed synthetic event templates. The positive and negative fixtures specify their expected outcomes and use distinct fixed markers. The supplied objective stays in manifest metadata.

The existing Evidence Vault service checks campaign write access when a campaign is supplied. It records custody events and verifies the blob after writing. The response includes the exact JSON text, its manifest, the SHA-256 digest, the evidence ID and the audit correlation ID.

The expected detection outcome describes the analyst's test objective. Detection results must be collected separately.

Users with evidence read permission can re-verify a generated fixture directly from the result panel. The action uses the existing Evidence Vault verification endpoint and records a custody event.

The Payloads Library lists active generated fixtures using `GET /api/v1/security-artifacts/validation-fixtures`. It requires evidence read permission, workspace membership and access to any associated campaign. The paginated response includes evidence ID, filename, size and SHA-256. The inventory covers fixtures created with the dedicated fixture classification. Earlier fixtures remain available as log evidence in the Evidence Vault. Generic evidence uploads cannot claim the fixture classification or append versions to generated fixtures.

In Purple Team Detection Engineering, open a Sigma rule and attach a generated fixture by evidence ID under Test datasets and match results. The fixture is read through Evidence Vault, which verifies its digest and logs access. The rule case records the source evidence ID and digest and copies only the synthetic event and expected result. Use the existing Validate syntax and Run tests actions to record match results for the rule version. These results describe synthetic tests. Coverage requires observed telemetry.
