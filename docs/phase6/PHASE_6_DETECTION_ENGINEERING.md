# Detection rule registry and lifecycle

Formats: Sigma, YARA, Suricata, OpenSearch query_string. SPL, KQL, ES|QL and EQL are **not supported**. The platform's older scanner rules are not imported into this registry.

```
draft -> (validate) -> review_required -> (review by another person) -> approved
      -> (positive AND negative cases pass) -> tested -> (admin, not the author) -> deployment_approved
      -> (person attests) -> deployed -> (telemetry names the rule) -> monitoring -> deprecated -> archived
```
`validating` is part of the validate call and is not stored as a resting state.

* Content is immutable per version. A change or rollback creates a new version that starts at draft; the previously deployed version number is kept.
* Review, test runs, deployments and every action are recorded (`px_rule_events`).
* **Deployment is not performed by the platform.** A person deploys in the product and records the rule's id there (`attested_unverified`). `verified` requires an event from that control that names that id after the attestation. No such event does not prove the rule is inactive.
* ATT&CK ids found in rule metadata become `suggested` mappings.
* A missing engine returns 503 and leaves the rule unvalidated.
* OpenSearch queries are validated through a connector; the registry cannot test them with sample cases.

Engines: `PHASE_6_SIGMA_ENGINE.md`, `PHASE_6_YARA_ENGINE.md`, `PHASE_6_SURICATA_ENGINE.md`.
