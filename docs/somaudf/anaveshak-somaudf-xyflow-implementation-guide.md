Based on the complete Anaveshak capability dossier—including its twelve engines, shared findings model, attack-chain intelligence, safety gates, manual workbench, integrations, air-gapped deployment, and enterprise controls—use the following as the development implementation brief. 

```text
ANAVESHAK × SOMAUDF (XYFLOW)
COMPLETE DEVELOPER INTEGRATION AND IMPLEMENTATION GUIDE

PURPOSE
=======

Integrate SomaUDF, implemented using XYFlow, into Anaveshak as its visual:

- Security orchestration layer.
- Investigation graph.
- Attack-path interface.
- Human approval system.
- Safety-control surface.
- Evidence and decision-provenance layer.
- Security automation studio.
- Reusable analyst-procedure engine.
- Purple Team exercise builder.
- Compliance evidence workflow.
- Model-governance interface.
- Organizational security knowledge system.

This is not a UI-only task.

The final system must connect the visual XYFlow canvas to real Anaveshak
capabilities through a secure, typed, versioned, auditable server-side
execution architecture.

The browser must never directly run scanners, scripts, shell commands,
exploits, device commands, cloud actions, or external integrations.

Every executable action must pass through the Anaveshak backend,
authorization system, scope engine, safety controls, policy engine,
worker system, evidence system, and audit system.


======================================================================
PART 1 — NON-NEGOTIABLE DESIGN PRINCIPLES
======================================================================

Before writing code, understand and follow these rules.

1. XYFlow is the visual authoring and visualization layer.

2. XYFlow is not the execution engine.

3. A node displayed in the browser represents a registered backend capability.

4. The browser sends a workflow definition to the backend.

5. The backend validates and compiles the workflow into an execution plan.

6. The execution plan is immutable for the duration of a run.

7. Workers execute the plan through durable backend events.

8. Every network action must inherit an authorized-target context.

9. Scope must be checked:
   - When a flow is validated.
   - When a run starts.
   - Immediately before every network action.

10. AI may recommend and explain.
    AI must not independently:
    - Run exploits.
    - Modify scope.
    - Approve actions.
    - Use credentials.
    - Close findings.
    - Delete evidence.
    - Publish client reports.
    - Change permissions.
    - Alter policies.

11. Dangerous actions require explicit human approval.

12. Preview and execution must remain two separate actions.

13. Every action and denial must be auditable.

14. Every workflow must support dry-run or simulation where technically possible.

15. Every workflow must be versioned.

16. Every node must have a typed input and typed output.

17. Arbitrary node-to-node connections must not be permitted.

18. Workflows must survive backend restarts.

19. A running flow must be pausable, cancellable, and recoverable.

20. The global kill switch must stop new work and safely interrupt active work.

21. Sensitive values must never be stored directly in the XYFlow JSON.

22. Secrets must be stored as secure references.

23. Evidence must be stored separately from workflow configuration.

24. Custom nodes must not execute unreviewed arbitrary code.

25. Air-gapped operation must remain fully supported.

26. Existing Anaveshak engines must remain usable without SomaUDF.

27. SomaUDF must enhance existing modules, not break or replace them.

28. Existing Anaveshak APIs should be wrapped behind capability adapters rather
    than directly embedded into individual React node components.

29. Business logic must live on the server.

30. UI state must never be treated as authoritative security state.


======================================================================
PART 2 — TARGET ARCHITECTURE
======================================================================

Build the following architecture:

React + TypeScript + XYFlow
        |
        v
SomaUDF Frontend Module
        |
        v
Anaveshak Flow API
        |
        +-- Flow Definition Service
        +-- Flow Validation Service
        +-- Capability Registry
        +-- Template Registry
        +-- Flow Compiler
        +-- Simulation Service
        +-- Approval Service
        +-- Policy and Safety Service
        +-- Evidence Service
        +-- Audit Service
        +-- Execution Query Service
        |
        v
Go Flow Orchestrator
        |
        +-- PostgreSQL
        +-- Redis
        +-- NATS JetStream
        +-- Object Storage
        +-- Anaveshak Engine Adapters
        +-- Integration Workers
        +-- Scanner Workers
        +-- AI and ML Workers
        +-- Reporting Workers
        +-- Notification Workers

Recommended responsibilities:

PostgreSQL:
- Flow definitions.
- Flow versions.
- Node definitions.
- Execution plans.
- Run state.
- Node-run state.
- Approvals.
- Policies.
- Templates.
- Comments.
- Audit metadata.
- Evidence metadata.
- Capability registration.
- Model references.
- Threat-feed references.

Redis:
- Distributed locks.
- Short-lived confirmation state.
- Rate-limit counters.
- Worker heartbeat cache.
- Temporary execution context.
- Idempotency cache.
- UI live-state cache.
- Session-related short-lived data.

NATS JetStream:
- Durable node dispatch.
- Node-completed events.
- Node-failed events.
- Approval-requested events.
- Approval-resolved events.
- Finding-created events.
- Evidence-produced events.
- Flow-paused events.
- Flow-resumed events.
- Kill-switch events.
- Retry events.
- Integration-delivery events.

Object storage:
- HTTP evidence.
- Screenshots.
- Scan artefacts.
- Reports.
- APK and IPA files.
- Binaries.
- Packet captures.
- Export bundles.
- Large logs.
- Emulation traces.
- Model artefacts.
- Threat-feed packages.

Do not store large evidence blobs directly in PostgreSQL.


======================================================================
PART 3 — RECOMMENDED REPOSITORY STRUCTURE
======================================================================

Use a structure equivalent to the following.

anaveshak/
├── frontend/
│   └── src/
│       ├── modules/
│       │   └── soma-udf/
│       │       ├── api/
│       │       │   ├── flows.api.ts
│       │       │   ├── runs.api.ts
│       │       │   ├── approvals.api.ts
│       │       │   ├── capabilities.api.ts
│       │       │   ├── templates.api.ts
│       │       │   ├── evidence.api.ts
│       │       │   └── simulations.api.ts
│       │       ├── canvas/
│       │       │   ├── SecurityFlowCanvas.tsx
│       │       │   ├── CanvasToolbar.tsx
│       │       │   ├── CanvasMinimap.tsx
│       │       │   ├── CanvasContextMenu.tsx
│       │       │   └── CanvasKeyboardShortcuts.tsx
│       │       ├── nodes/
│       │       │   ├── base/
│       │       │   │   ├── BaseNode.tsx
│       │       │   │   ├── NodeHeader.tsx
│       │       │   │   ├── NodeStatus.tsx
│       │       │   │   ├── NodeHandles.tsx
│       │       │   │   └── NodeEvidenceBadge.tsx
│       │       │   ├── discovery/
│       │       │   ├── testing/
│       │       │   ├── intelligence/
│       │       │   ├── reasoning/
│       │       │   ├── safety/
│       │       │   ├── approval/
│       │       │   ├── integrations/
│       │       │   ├── evidence/
│       │       │   ├── mobile/
│       │       │   ├── binary/
│       │       │   ├── cloud/
│       │       │   └── code-security/
│       │       ├── edges/
│       │       │   ├── SecurityEdge.tsx
│       │       │   ├── EvidenceEdge.tsx
│       │       │   ├── BlockingEdge.tsx
│       │       │   ├── ApprovalEdge.tsx
│       │       │   └── InferenceEdge.tsx
│       │       ├── inspector/
│       │       │   ├── NodeInspector.tsx
│       │       │   ├── ConfigurationTab.tsx
│       │       │   ├── InputsTab.tsx
│       │       │   ├── OutputsTab.tsx
│       │       │   ├── SafetyTab.tsx
│       │       │   ├── EvidenceTab.tsx
│       │       │   ├── PermissionsTab.tsx
│       │       │   ├── LogsTab.tsx
│       │       │   └── HistoryTab.tsx
│       │       ├── execution/
│       │       │   ├── RunDrawer.tsx
│       │       │   ├── RunTimeline.tsx
│       │       │   ├── ApprovalPanel.tsx
│       │       │   ├── NodeRunDetails.tsx
│       │       │   └── ExecutionMetrics.tsx
│       │       ├── templates/
│       │       │   ├── TemplateBrowser.tsx
│       │       │   ├── TemplatePreview.tsx
│       │       │   └── TemplateInstaller.tsx
│       │       ├── graphs/
│       │       │   ├── FindingInvestigationGraph.tsx
│       │       │   ├── AssetExposureGraph.tsx
│       │       │   ├── AttackPathGraph.tsx
│       │       │   ├── ComplianceEvidenceGraph.tsx
│       │       │   └── DecisionReplayGraph.tsx
│       │       ├── simulation/
│       │       │   ├── SimulationPanel.tsx
│       │       │   ├── ScopeImpactView.tsx
│       │       │   └── DataEgressView.tsx
│       │       ├── state/
│       │       │   ├── flow.store.ts
│       │       │   ├── run.store.ts
│       │       │   └── selection.store.ts
│       │       ├── types/
│       │       │   ├── flow.types.ts
│       │       │   ├── node.types.ts
│       │       │   ├── run.types.ts
│       │       │   └── capability.types.ts
│       │       └── utils/
│       │           ├── autoLayout.ts
│       │           ├── graphFilters.ts
│       │           ├── schemaValidation.ts
│       │           └── nodeFactory.ts
│       └── routes/
│           └── security-flows.routes.tsx
│
├── backend/
│   ├── cmd/
│   │   ├── flow-api/
│   │   ├── flow-orchestrator/
│   │   └── flow-worker/
│   ├── internal/
│   │   ├── flow/
│   │   │   ├── domain/
│   │   │   ├── repository/
│   │   │   ├── service/
│   │   │   ├── validator/
│   │   │   ├── compiler/
│   │   │   ├── simulator/
│   │   │   └── versioning/
│   │   ├── capability/
│   │   │   ├── registry/
│   │   │   ├── adapter/
│   │   │   ├── schema/
│   │   │   └── permissions/
│   │   ├── execution/
│   │   │   ├── orchestrator/
│   │   │   ├── scheduler/
│   │   │   ├── dispatcher/
│   │   │   ├── state_machine/
│   │   │   ├── retry/
│   │   │   └── recovery/
│   │   ├── approval/
│   │   ├── safety/
│   │   ├── scope/
│   │   ├── policy/
│   │   ├── evidence/
│   │   ├── audit/
│   │   ├── templates/
│   │   ├── integrations/
│   │   └── realtime/
│   ├── adapters/
│   │   ├── recon/
│   │   ├── webscan/
│   │   ├── api_security/
│   │   ├── exploit_intelligence/
│   │   ├── threat_intelligence/
│   │   ├── sast/
│   │   ├── sca/
│   │   ├── secrets/
│   │   ├── cloud/
│   │   ├── containers/
│   │   ├── mobile/
│   │   ├── binary/
│   │   ├── ai_triage/
│   │   ├── reporting/
│   │   └── integrations/
│   └── migrations/
│
├── schemas/
│   ├── flow-definition.schema.json
│   ├── capability.schema.json
│   ├── node-config.schema.json
│   ├── execution-plan.schema.json
│   ├── approval.schema.json
│   └── evidence.schema.json
│
├── templates/
│   ├── discovery/
│   ├── application-security/
│   ├── devsecops/
│   ├── cloud/
│   ├── mobile/
│   ├── binary/
│   ├── response/
│   ├── purple-team/
│   └── compliance/
│
└── tests/
    ├── contract/
    ├── integration/
    ├── execution/
    ├── security/
    ├── safety/
    ├── recovery/
    ├── airgap/
    └── e2e/


======================================================================
PART 4 — STEP 1: INVENTORY EXISTING ANAVESHAK CAPABILITIES
======================================================================

Do not begin by creating visual nodes.

First create a complete capability inventory of the existing platform.

Create a table with these fields:

- Capability ID.
- Existing module.
- Existing API endpoint.
- Existing service.
- Existing job or worker.
- Input format.
- Output format.
- Required role.
- Required permission.
- Target scope requirement.
- Can access network?
- Can change external state?
- Can run code?
- Can expose sensitive data?
- Can use credentials?
- Risk classification.
- Timeout behaviour.
- Current audit behaviour.
- Evidence generated.
- Retry safety.
- Idempotent?
- Air-gap compatible?
- Candidate SomaUDF node.
- Adapter required?
- Missing API?
- Implementation owner.

Inventory at least:

1. Authorized-target management.
2. Scope validation.
3. Reconnaissance.
4. Subdomain discovery.
5. Certificate Transparency.
6. Port discovery.
7. Service fingerprinting.
8. Endpoint discovery.
9. Shadow API discovery.
10. Subdomain takeover.
11. Web scanning.
12. API scanning.
13. GraphQL testing.
14. WebSocket testing.
15. Authentication testing.
16. Business-logic testing.
17. Blind callback verification.
18. Browser validation.
19. Custom YAML tests.
20. Exploit-DB lookup.
21. NVD lookup.
22. CISA KEV lookup.
23. OSV lookup.
24. Exploit playbook generation.
25. PoC preview.
26. PoC confirmation.
27. Sandboxed execution.
28. AI anomaly detection.
29. Local LLM triage.
30. AI explanation.
31. Detection retraining.
32. Model evaluation.
33. SAST.
34. SCA.
35. Secret scanning.
36. Repository-history scanning.
37. IaC scanning.
38. Container scanning.
39. Kubernetes scanning.
40. Live cloud posture.
41. APK analysis.
42. IPA analysis.
43. Frida instrumentation.
44. Binary disassembly.
45. Emulation.
46. Control-flow analysis.
47. Purple Team exercises.
48. Intruder.
49. Repeater.
50. Proxy.
51. Finding creation.
52. Finding correlation.
53. CVSS calculation.
54. Finding validation.
55. Reporting.
56. GitHub integration.
57. Jira integration.
58. Slack integration.
59. Webhooks.
60. CI/CD CLI.
61. Compliance mapping.
62. Notifications.
63. Scheduling.
64. Audit logging.
65. Backup and restore.
66. Prometheus metrics.
67. REST API.
68. GraphQL API.
69. Role and permission management.
70. Workspace management.

Deliverable:

docs/soma-udf/capability-inventory.md

Do not proceed until this inventory is reviewed.


======================================================================
PART 5 — STEP 2: CREATE THE CAPABILITY REGISTRY
======================================================================

Create a backend Capability Registry.

The frontend must load available node types from this registry.

Do not hard-code every capability definition only inside React.

Each registered capability must contain:

{
  "capability_id": "recon.subdomain_discovery",
  "version": "1.0.0",
  "name": "Discover Subdomains",
  "category": "discovery",
  "description": "Discovers subdomains within an authorized domain.",
  "input_schema": {},
  "output_schema": {},
  "config_schema": {},
  "required_permissions": [],
  "required_roles": [],
  "risk_class": "low",
  "execution_mode": "worker",
  "network_access": true,
  "requires_authorized_target": true,
  "requires_scope_check": true,
  "requires_human_approval": false,
  "supports_simulation": true,
  "supports_airgap": true,
  "timeout_seconds": 600,
  "max_retries": 2,
  "idempotency_strategy": "run-node-target",
  "evidence_types": [],
  "adapter": "recon_subdomain_adapter",
  "ui_component": "DiscoveryNode",
  "deprecated": false
}

Risk classes:

- informational.
- low.
- moderate.
- elevated.
- dangerous.
- prohibited.

Execution modes:

- synchronous.
- worker.
- human.
- conditional.
- advisory.
- read-only.
- external-integration.

All dangerous capabilities must require:

- Authorized target.
- Independent scope check.
- Correct role.
- Correct permission.
- Human approval.
- Action preview.
- Expiring confirmation token.
- Audit logging.
- Bounded execution.
- Output limits.


======================================================================
PART 6 — STEP 3: DEFINE THE FLOW DATA MODEL
======================================================================

Implement the following primary entities.

FLOW
----

- id
- workspace_id
- name
- description
- purpose
- owner_user_id
- current_version
- status
- classification
- autonomy_level
- default_environment
- created_at
- updated_at
- archived_at

FLOW_VERSION
------------

- id
- flow_id
- version_number
- definition_json
- definition_hash
- created_by
- created_at
- validation_status
- validation_report
- simulation_report
- approval_status
- approved_by
- approved_at
- published_at
- supersedes_version_id

FLOW_NODE
---------

- id
- flow_version_id
- capability_id
- capability_version
- name
- configuration_json
- position_x
- position_y
- width
- height
- group_id
- risk_class
- disabled
- metadata_json

FLOW_EDGE
---------

- id
- flow_version_id
- source_node_id
- source_handle
- target_node_id
- target_handle
- relationship_type
- condition_json
- mapping_json
- metadata_json

FLOW_RUN
--------

- id
- flow_id
- flow_version_id
- workspace_id
- status
- trigger_type
- triggered_by
- environment
- scope_snapshot_json
- policy_snapshot_json
- capability_snapshot_json
- model_snapshot_json
- threat_feed_snapshot_json
- started_at
- completed_at
- paused_at
- cancelled_at
- cancellation_reason
- kill_switch_state
- summary_json

NODE_RUN
--------

- id
- flow_run_id
- node_id
- capability_id
- capability_version
- status
- attempt_number
- input_reference
- output_reference
- evidence_references
- worker_id
- started_at
- completed_at
- timeout_at
- error_code
- error_message
- retry_at
- metrics_json

APPROVAL_REQUEST
----------------

- id
- flow_run_id
- node_run_id
- action_type
- action_preview
- target_snapshot
- scope_snapshot
- risk_summary
- requested_by
- required_role
- required_permission
- status
- approved_by
- decision_reason
- requested_at
- expires_at
- resolved_at
- confirmation_token_hash

EVIDENCE_REFERENCE
------------------

- id
- workspace_id
- evidence_type
- object_storage_key
- content_hash
- source_node_run_id
- source_engine
- classification
- redaction_status
- mime_type
- size
- created_at
- retention_policy
- chain_of_custody_json

AUDIT_EVENT
-----------

- id
- workspace_id
- actor_type
- actor_id
- action
- resource_type
- resource_id
- flow_run_id
- node_run_id
- previous_state_hash
- new_state_hash
- result
- reason
- timestamp
- correlation_id
- metadata_json


======================================================================
PART 7 — STEP 4: IMPLEMENT STRONGLY TYPED CONNECTIONS
======================================================================

Do not allow a user to connect every node to every other node.

Each capability must publish output ports.

Each capability must declare input ports.

Example:

Discover Subdomains output:
- discovered_domains: DomainCollection
- rejected_domains: DomainCollection
- evidence: EvidenceCollection

Port Scan input:
- targets: HostCollection

This connection is valid only if the backend confirms that:

DomainCollection can be converted to HostCollection.

Create a type system including:

- Domain.
- DomainCollection.
- Host.
- HostCollection.
- IPAddress.
- CIDR.
- URL.
- URLCollection.
- Endpoint.
- EndpointCollection.
- APIEndpoint.
- Repository.
- Commit.
- SourceTree.
- DependencyManifest.
- SBOM.
- CloudAccount.
- CloudResource.
- ContainerImage.
- KubernetesManifest.
- MobileApplication.
- BinaryArtefact.
- Finding.
- FindingCollection.
- Evidence.
- EvidenceCollection.
- ThreatRecord.
- CVERecord.
- ExploitRecord.
- AttackPath.
- UserSession.
- AuthenticatedJourney.
- ApprovalDecision.
- Report.
- Ticket.
- ControlMapping.
- ModelEvaluation.

Validation must happen:

- In the frontend for immediate feedback.
- Again in the backend as the authoritative check.

The backend must reject invalid connections even if the client bypasses
frontend validation.


======================================================================
PART 8 — STEP 5: BUILD FLOW VALIDATION
======================================================================

Create a validation pipeline that runs in this order:

1. JSON schema validation.
2. Flow metadata validation.
3. Node existence validation.
4. Capability-version validation.
5. Node-configuration validation.
6. Edge and port-type validation.
7. Required-input validation.
8. Cycle validation.
9. Loop-limit validation.
10. Permission validation.
11. Role validation.
12. Authorized-target validation.
13. Scope validation.
14. Safety-node validation.
15. Dangerous-action validation.
16. Human-approval validation.
17. Secret-reference validation.
18. Data-classification validation.
19. Data-egress validation.
20. Integration-credential validation.
21. Timeout validation.
22. Retry-safety validation.
23. Resource-limit validation.
24. Air-gap compatibility validation.
25. Deprecated-capability validation.
26. Policy validation.
27. Evidence-requirement validation.
28. Orphan-node validation.
29. Unreachable-node validation.
30. Terminal-state validation.

Return a structured validation report:

- Errors.
- Warnings.
- Security warnings.
- Data-egress warnings.
- Missing configuration.
- Missing permissions.
- Missing approvals.
- Missing evidence paths.
- Deprecated nodes.
- Estimated runtime.
- Estimated number of targets.
- Estimated external calls.
- Estimated output volume.

A flow with validation errors cannot be published or executed.


======================================================================
PART 9 — STEP 6: BUILD THE FLOW COMPILER
======================================================================

The flow compiler converts the editable graph into an immutable execution plan.

Compiler responsibilities:

1. Resolve capability versions.
2. Resolve node configuration.
3. Resolve secret references.
4. Resolve workspace policies.
5. Resolve role requirements.
6. Insert mandatory safety checks.
7. Insert scope checks before network actions.
8. Insert audit events.
9. Insert evidence capture requirements.
10. Insert rate limits.
11. Insert timeout guards.
12. Insert circuit-breaker rules.
13. Insert retry policies.
14. Insert idempotency keys.
15. Resolve execution order.
16. Resolve conditional branches.
17. Resolve loops and maximum iterations.
18. Resolve parallel branches.
19. Resolve join behaviour.
20. Resolve failure behaviour.
21. Resolve cancellation behaviour.
22. Resolve data transformations.
23. Resolve redaction requirements.
24. Resolve external-delivery policies.
25. Produce a signed execution-plan hash.

The compiler must automatically add non-removable system steps around
high-risk nodes.

Example compiled plan:

User-visible node:
Run Gated Proof of Concept

Compiled backend sequence:
- Verify global kill switch.
- Verify user session.
- Verify administrator role.
- Verify permission.
- Verify target authorization.
- Verify target authorization expiry.
- Verify scope.
- Verify independent scope engine.
- Verify script version.
- Run script static safety inspection.
- Generate exact preview.
- Request human approval.
- Verify approval token.
- Verify token expiry.
- Verify action and target match token.
- Start sandbox.
- Apply time limit.
- Apply memory limit.
- Apply output-size limit.
- Execute.
- Capture result.
- Capture evidence.
- Stop sandbox.
- Write immutable audit event.
- Update finding.
- Notify relevant users.

Do not rely on the user manually inserting all of these nodes.


======================================================================
PART 10 — STEP 7: IMPLEMENT THE EXECUTION STATE MACHINE
======================================================================

Use explicit run states.

FLOW RUN STATES
---------------

- created
- validating
- rejected
- compiled
- queued
- running
- awaiting_approval
- paused
- cancelling
- cancelled
- failed
- completed
- completed_with_warnings
- killed

NODE RUN STATES
---------------

- pending
- ready
- queued
- running
- awaiting_approval
- retry_wait
- blocked
- skipped
- cancelled
- failed
- completed
- completed_with_warnings
- killed

Rules:

- Only valid state transitions are allowed.
- State changes must use database transactions.
- State changes must emit durable events.
- Duplicate events must be safe.
- Worker restarts must not duplicate unsafe actions.
- Completion must be recorded before downstream dispatch.
- Retried actions must use idempotency keys.
- Dangerous actions must not automatically retry.
- External ticket creation must use idempotency keys.
- Notification retries must not create duplicate alerts.
- Webhook retries must preserve the same event ID.
- A failed branch must follow the configured failure policy.


======================================================================
PART 11 — STEP 8: CREATE ANAVESHAK ENGINE ADAPTERS
======================================================================

Do not rewrite existing Anaveshak engines.

Create adapters around them.

Each adapter must implement a shared interface equivalent to:

type CapabilityAdapter interface {
    ValidateConfig(ctx context.Context, config map[string]any) error
    Simulate(ctx context.Context, input Input, config Config) (SimulationResult, error)
    Execute(ctx context.Context, request ExecutionRequest) (ExecutionResult, error)
    Cancel(ctx context.Context, executionID string) error
    Health(ctx context.Context) HealthStatus
    Describe() CapabilityDescriptor
}

Each adapter must:

- Convert SomaUDF input into the engine’s native input.
- Call the existing Anaveshak service.
- Poll or subscribe to execution status.
- Convert native output into typed SomaUDF output.
- Register evidence.
- Redact sensitive data.
- Emit audit events.
- Return consistent error codes.
- Support cancellation where possible.
- Report whether retry is safe.
- Report whether simulation is supported.
- Preserve existing engine-level safety controls.

Build adapters in this priority:

1. Authorized-target adapter.
2. Scope-validation adapter.
3. Reconnaissance adapter.
4. Web-scan adapter.
5. API-scan adapter.
6. Finding adapter.
7. Exploit-intelligence adapter.
8. AI-triage adapter.
9. Report adapter.
10. Jira adapter.
11. GitHub adapter.
12. Slack adapter.
13. Webhook adapter.
14. SAST adapter.
15. SCA adapter.
16. Secrets adapter.
17. Cloud adapter.
18. Container adapter.
19. Mobile adapter.
20. Binary adapter.
21. Purple Team adapter.
22. Compliance adapter.


======================================================================
PART 12 — STEP 9: IMPLEMENT SAFETY-BY-CONSTRUCTION
======================================================================

Build a central Safety Service.

Do not duplicate safety logic differently inside each frontend node.

Safety Service checks must include:

- Global kill-switch status.
- Authorized-target status.
- Authorization expiry.
- Engagement status.
- Domain scope.
- IP scope.
- CIDR scope.
- URL scope.
- Third-party infrastructure exclusion.
- Shared-service exclusion.
- Production-system classification.
- Request-rate limits.
- Login-attempt limits.
- Single-IP requirements.
- Sensitive-data stop rules.
- Leaked-credential refusal.
- Dangerous payload detection.
- Script inspection.
- Command inspection.
- Network-egress restrictions.
- Data-egress restrictions.
- Role checks.
- Permission checks.
- Human approval.
- Change-window checks.
- Workspace policy.
- Client-specific rules.
- Bug-bounty rules.
- Air-gap policy.

Safety decisions must return:

- allowed
- denied
- approval_required
- additional_validation_required
- simulation_only
- policy_exception_required

Every decision must include:

- Rule ID.
- Decision.
- Reason.
- Evidence.
- Actor.
- Target.
- Timestamp.
- Policy version.
- Scope version.
- Correlation ID.


======================================================================
PART 13 — STEP 10: IMPLEMENT HUMAN APPROVALS
======================================================================

Approval nodes must be first-class backend objects.

Do not implement approval as a browser confirmation dialog.

Approval workflow:

1. Node becomes ready.
2. Backend creates ApprovalRequest.
3. Backend stores exact action preview.
4. Backend stores target snapshot.
5. Backend stores scope snapshot.
6. Backend stores configuration hash.
7. Backend stores script or payload hash.
8. Backend calculates required role.
9. Authorized users receive notification.
10. Reviewer opens approval panel.
11. Reviewer sees exact action.
12. Reviewer sees target.
13. Reviewer sees risk.
14. Reviewer sees evidence.
15. Reviewer approves or denies with reason.
16. Backend creates a short-lived confirmation token.
17. Token is bound to:
    - Node run.
    - Action.
    - Target.
    - Payload hash.
    - Approver.
    - Expiry.
18. Worker presents the token.
19. Backend validates exact match.
20. Execution proceeds or is denied.
21. Result is permanently audited.

Never allow:

- Reuse of tokens.
- Token approval for a different target.
- Token approval for modified script.
- Bulk approval of unrelated dangerous actions.
- AI-generated approvals.
- Approval through URL parameters.
- Client-only approval state.
- Long-lived approval tokens.


======================================================================
PART 14 — STEP 11: IMPLEMENT THE XYFLOW FRONTEND
======================================================================

Build the frontend in small steps.

STEP 11.1 — BASIC CANVAS
------------------------

Implement:

- XYFlow canvas.
- Zoom.
- Pan.
- Minimap.
- Grid.
- Snap-to-grid.
- Node selection.
- Edge creation.
- Node deletion.
- Multi-select.
- Copy and paste.
- Undo and redo.
- Keyboard navigation.
- Save draft.

STEP 11.2 — LOAD NODES FROM CAPABILITY REGISTRY
-----------------------------------------------

Frontend calls:

GET /api/v1/flow-capabilities

Build node palette dynamically from the response.

Group by:

- Inputs.
- Discovery.
- Testing.
- Code security.
- Cloud and container.
- Mobile.
- Binary.
- Intelligence.
- Reasoning.
- Safety.
- Approvals.
- Evidence.
- Integrations.
- Actions.

STEP 11.3 — NODE FACTORY
------------------------

Use a common BaseNode.

Every node should consistently show:

- Name.
- Category.
- Status.
- Risk badge.
- Capability version.
- Input ports.
- Output ports.
- Validation errors.
- Evidence count.
- Approval state.
- Scope state.
- Execution duration.
- Retry count.

STEP 11.4 — NODE INSPECTOR
--------------------------

Selecting a node opens the right-side inspector.

Required tabs:

- Configuration.
- Inputs.
- Outputs.
- Safety.
- Permissions.
- Evidence.
- History.
- Logs.
- Metrics.
- Comments.
- Documentation.

Generate configuration forms from JSON Schema.

Do not hand-code a separate configuration form for every simple node.

Allow custom components only where generic forms are insufficient.

STEP 11.5 — EDGE VALIDATION
---------------------------

When connecting nodes:

1. Read source output type.
2. Read target input type.
3. Check local compatibility.
4. Show immediate error if invalid.
5. Ask backend for authoritative validation when saved.
6. Prevent publication if invalid.

STEP 11.6 — VISUAL RISK LANGUAGE
--------------------------------

Use consistent visual treatment:

Green:
- Passive.
- Read-only.
- Safe automatic operation.

Blue:
- Processing.
- Analysis.
- Evidence.
- Reporting.

Amber:
- Elevated risk.
- Authentication.
- External integration.
- Conditional execution.

Red:
- Dangerous.
- Exploit.
- Runtime manipulation.
- State-changing test.

Black or locked:
- Prohibited.
- Out of scope.
- Policy denied.
- Missing authorization.

Do not rely only on colour.
Also use text, borders, icons, and labels for accessibility.

STEP 11.7 — SUBFLOWS
--------------------

Allow users to collapse related nodes into subflows.

Examples:

- Reconnaissance.
- Web scan.
- Validation.
- Triage.
- Reporting.
- Jira delivery.

Subflows must preserve:

- Typed inputs.
- Typed outputs.
- Internal version.
- Internal audit trail.
- Expand and inspect capability.

STEP 11.8 — LARGE GRAPH SUPPORT
-------------------------------

Implement:

- Lazy expansion.
- Server-side graph queries.
- Node clustering.
- Progressive rendering.
- Semantic zoom.
- Graph filters.
- Auto-layout in a web worker.
- Limit visible node count.
- Saved views.
- Focus mode.
- Neighbour expansion.
- Timeline filtering.
- Evidence filtering.

Do not render an entire enterprise asset graph at once.


======================================================================
PART 15 — STEP 12: ADD THE REQUIRED CANVAS MODES
======================================================================

Implement distinct modes rather than one overloaded canvas.

1. BUILD MODE
   - Edit nodes.
   - Edit edges.
   - Configure.
   - Validate.
   - Simulate.
   - Publish.

2. RUN MODE
   - Read-only structure.
   - Live status.
   - Logs.
   - Approvals.
   - Pause.
   - Cancel.
   - Kill switch.

3. INVESTIGATE MODE
   - Explore evidence.
   - Expand relationships.
   - Add hypotheses.
   - Add notes.
   - Correlate findings.
   - Convert investigation branch into a reusable flow.

4. SIMULATE MODE
   - No live target activity.
   - Show targets.
   - Show scope.
   - Show required approvals.
   - Show integrations.
   - Show data egress.
   - Show estimated resource usage.
   - Show possible policy blocks.

5. REPLAY MODE
   - Reconstruct a historical run.
   - Use historical versions.
   - Show exact decisions and evidence.

6. DIFFERENTIAL MODE
   - Compare two runs.
   - Compare before and after remediation.
   - Compare two workflow versions.
   - Compare intended and actual state.

7. EXECUTIVE MODE
   - Collapse technical nodes.
   - Show business services.
   - Show attack paths.
   - Show risk.
   - Show owners.
   - Show decisions required.


======================================================================
PART 16 — STEP 13: BUILD CONTEXTUAL ANAVESHAK INTEGRATIONS
======================================================================

Do not make Security Flows only a separate menu page.

Add SomaUDF entry points throughout Anaveshak.

ASSET PAGE
----------

Add:

Open Exposure Flow

Generated graph:

Asset
→ Domains
→ IPs
→ Ports
→ Services
→ Technologies
→ Endpoints
→ APIs
→ Cloud resources
→ Repositories
→ Findings
→ Threat intelligence
→ Business owners
→ Tickets
→ Controls

FINDING PAGE
------------

Add:

Open Investigation Graph

Generated graph:

Finding
→ Evidence
→ Validation signals
→ Related findings
→ Root cause
→ Exploit records
→ CVEs
→ Threat intelligence
→ Attack paths
→ Affected assets
→ Controls
→ Remediation
→ Ticket
→ Fix
→ Retest

RECONNAISSANCE PAGE
-------------------

Add:

View as Flow

Show:

Authorize
→ Discover
→ Resolve
→ Fingerprint
→ Enumerate
→ Classify
→ Hand off to scanners

ATTACK CHAIN PAGE
-----------------

Use XYFlow as the primary attack-path view.

REPORT PAGE
-----------

Add:

View Evidence Lineage

Show how every report statement is linked to findings and evidence.

PURPLE TEAM PAGE
----------------

Use XYFlow as the exercise-planning and evidence-tracking surface.

COMPLIANCE PAGE
---------------

Add:

Open Control Evidence Flow

MODEL PAGE
----------

Add:

Open Model Lifecycle Flow

Show training, evaluation, approval, deployment, and rollback.


======================================================================
PART 17 — STEP 14: BUILD THE FIRST PRODUCTION FLOW
======================================================================

Do not begin with the most complex flow.

Build this first:

EXTERNAL ATTACK SURFACE TO VERIFIED FINDING

Flow:

Manual Trigger or Schedule
→ Select Authorized Root Domain
→ Validate Authorization
→ Validate Scope
→ Discover Subdomains
→ Query Certificate Transparency
→ Resolve DNS
→ Detect Dangling Records
→ Map Ports
→ Fingerprint Services
→ Discover Endpoints
→ Discover Shadow APIs
→ Classify Assets
→ Run Non-Destructive Web Checks
→ Validate Findings
→ Match Exploit Intelligence
→ Match Threat Intelligence
→ Calculate Risk
→ AI Advisory Triage
→ Human Review
→ Create Finding
→ Create Jira Ticket for Verified High/Critical Findings
→ Send Slack Notification
→ Generate Summary Report

Required tests:

- Out-of-scope subdomain is rejected.
- Third-party CDN target is excluded.
- Authorization expiry stops flow.
- Discovery respects recursion limits.
- Scan respects request limits.
- Finding includes evidence.
- AI cannot directly create an approved exploit action.
- Jira is not duplicated after retry.
- Slack failure does not fail the security scan.
- Run survives orchestrator restart.
- Run can be cancelled.
- Kill switch stops dispatch.
- Audit contains every action.
- Air-gap mode excludes unavailable external queries or uses imported data.


======================================================================
PART 18 — STEP 15: BUILD ALL REQUIRED PRODUCTION TEMPLATES
======================================================================

After the first production flow works, ship these templates.

1. External Attack Surface Discovery.
2. New Subdomain Monitoring.
3. Certificate Transparency Drift.
4. Subdomain Takeover Investigation.
5. Standard Web Application Assessment.
6. Authenticated Web Assessment.
7. REST API Assessment.
8. GraphQL Security Assessment.
9. WebSocket Assessment.
10. API Authorization and BOLA Assessment.
11. Banking Transaction Journey Assessment.
12. Pull Request Security Gate.
13. Nightly Repository Assessment.
14. Critical Dependency Response.
15. Secret Exposure Response.
16. Container Release Gate.
17. Infrastructure-as-Code Gate.
18. AWS Posture Review.
19. Kubernetes Exposure Review.
20. Cloud Identity Attack Path.
21. Android Static Assessment.
22. Android Dynamic Assessment.
23. iOS Static Assessment.
24. Unknown Binary Triage.
25. Malware Behaviour Review.
26. CISA KEV Emergency Review.
27. Zero-Day Exposure Search.
28. Verified Finding to Jira to Fix to Retest.
29. Ransomware Purple Team Exercise.
30. Supply-Chain Purple Team Exercise.
31. PCI DSS Evidence Flow.
32. SOC 2 Evidence Flow.
33. OWASP ASVS Application Review.
34. ISO 27001 Technical Evidence Flow.

Every template must include:

- Description.
- Intended user.
- Supported environments.
- Input requirements.
- Required roles.
- Required permissions.
- Risk level.
- Automatic actions.
- Human-gated actions.
- Expected outputs.
- Failure behaviour.
- Air-gap compatibility.
- Version.
- Test coverage.


======================================================================
PART 19 — STEP 16: BUILD AUTHENTICATED JOURNEY FLOWS
======================================================================

This is required for deeper business-logic testing.

Create an Authenticated Journey Recorder.

The user should be able to:

1. Start a proxy session.
2. Log in as an authorized test user.
3. Perform a legitimate journey.
4. Capture each request and response.
5. Select which values become variables.
6. Mark the resource owner.
7. Mark the expected role.
8. Mark expected state changes.
9. Mark sensitive fields.
10. Save the journey as a graph.

Example:

Login
→ Select Account
→ View Balance
→ Add Beneficiary
→ Approve Transaction
→ Download Statement
→ Logout

Allow controlled mutations:

- Change user.
- Change role.
- Change tenant.
- Change account ID.
- Change object ID.
- Change session.
- Remove a required step.
- Reorder steps.
- Replay an earlier request.
- Change transaction value.
- Change approval identity.
- Change device context.

The system must compare:

Expected outcome
versus
Observed outcome

Produce findings only when supported by evidence.

Require explicit configured test sessions.
Never discover and use credentials automatically.


======================================================================
PART 20 — STEP 17: BUILD ATTACK-PATH INTELLIGENCE
======================================================================

Represent findings and relationships as a security graph.

Required node classes:

- Asset.
- Application.
- Endpoint.
- API.
- Identity.
- Role.
- Credential.
- Cloud resource.
- Data resource.
- Finding.
- Vulnerability.
- Exploit.
- Threat record.
- Business service.
- Security control.
- Remediation.
- Ticket.
- Evidence.
- Assumption.

Required relationship classes:

- exposes
- contains
- runs
- depends_on
- authenticates_to
- authorized_for
- can_access
- can_modify
- can_assume
- enables
- blocks
- validates
- contradicts
- affects
- owned_by
- remediated_by
- evidenced_by
- leads_to

Every relationship must specify:

- Observed fact.
- Rule-derived.
- Analyst hypothesis.
- AI inference.
- Imported relationship.

Display these differently.

Never show inferred relationships as proven facts.

Add:

- Confidence.
- Evidence.
- Source.
- Created time.
- Last verified time.
- Expiry.
- Analyst confirmation.


======================================================================
PART 21 — STEP 18: BUILD ATTACK-PATH BREAKER
======================================================================

After attack-path graphs work, build remediation simulation.

Input:

- One or more attack paths.
- Available remediations.
- Remediation cost.
- Operational impact.
- Owner.
- Estimated implementation time.
- Risk reduction.

Calculate:

- Smallest remediation set.
- Lowest-cost remediation set.
- Fastest remediation set.
- Lowest operational-impact set.
- Maximum attack-path reduction.
- Mandatory control repairs.
- Residual attack paths.

Display:

Before
versus
After

This feature must simulate graph effects.
It must not modify infrastructure automatically.


======================================================================
PART 22 — STEP 19: BUILD EVIDENCE AND DECISION PROVENANCE
======================================================================

Every important outcome must be traceable.

For every finding, preserve:

- Input target.
- Authorized scope.
- Test definition.
- Test version.
- Engine version.
- Request.
- Response.
- Validation signal.
- Browser proof.
- Callback proof.
- Matching CVE.
- Matching exploit.
- Threat context.
- AI advisory.
- AI model version.
- Human decision.
- Severity decision.
- Remediation.
- Ticket.
- Fix reference.
- Retest.
- Closure.

Add Decision Replay.

Decision Replay must answer:

- What information existed at the time?
- Which rules fired?
- Which model was used?
- What did the model recommend?
- What evidence supported it?
- What evidence contradicted it?
- Who accepted or rejected the recommendation?
- Which policy allowed or denied the next action?
- What happened after the decision?


======================================================================
PART 23 — STEP 20: BUILD AI-ASSISTED FLOW GENERATION
======================================================================

Only implement this after validation, compilation, safety, and simulation work.

User example:

“Discover new staging subdomains every night, run non-destructive tests,
send verified critical findings to Jira and Slack, and ask me before
authenticated testing.”

AI produces a draft workflow.

Mandatory safeguards:

1. AI cannot publish.
2. AI cannot execute.
3. AI cannot remove mandatory safety controls.
4. AI cannot insert hidden nodes.
5. AI must display assumptions.
6. AI must display missing configuration.
7. AI must display affected targets.
8. AI must display data leaving the platform.
9. AI must display actions requiring approval.
10. AI-generated flows must pass normal validation.
11. AI-generated flows must be simulated.
12. Human must approve publication.

AI-generated node configuration must use schemas.
Do not accept free-form executable code from the model.


======================================================================
PART 24 — STEP 21: BUILD THE SELF-IMPROVING MODEL FLOW
======================================================================

Represent model lifecycle as:

Completed Scan
→ Extract Features
→ Validate Labels
→ Store Features
→ Check Sample Count
→ Train Candidate Model
→ Back-Test
→ Calculate Precision
→ Calculate Recall
→ Calculate F1
→ Measure False Positives
→ Measure False Negatives
→ Compare Critical-Class Performance
→ Drift Check
→ Human Approval
→ Canary
→ Monitor
→ Promote or Roll Back

Promotion rules must include:

- Minimum sample size.
- Precision threshold.
- Recall threshold.
- Critical false-negative threshold.
- Per-engine performance.
- Per-technology performance.
- Performance against prior model.
- Rollback capability.

Do not automatically promote a model based only on aggregate accuracy.


======================================================================
PART 25 — STEP 22: BUILD COMPLIANCE EVIDENCE FLOWS
======================================================================

Represent controls as executable evidence workflows.

Example control:

Only authorized users may access customer statements.

Compiled flow:

Select Authorized Users
→ Record Valid Journey
→ Create Alternate Role Session
→ Replay Statement Request
→ Compare Authorization
→ Capture Evidence
→ Map to Control
→ Human Review
→ Create Exception if Failed
→ Generate Evidence Package

Each control node must show:

- Framework.
- Control ID.
- Requirement.
- Related findings.
- Related assets.
- Evidence available.
- Missing evidence.
- Owner.
- Last tested.
- Test result.
- Exception.
- Exception expiry.
- Remediation.
- Retest.

Do not represent flow completion as certification.


======================================================================
PART 26 — STEP 23: BUILD PURPLE TEAM FLOWS
======================================================================

Build a Purple Team template format.

Required phases:

- Objective.
- Scope.
- Rules of engagement.
- Initial access.
- Execution.
- Persistence.
- Privilege escalation.
- Lateral movement.
- Collection.
- Impact.
- Detection review.
- Lessons learned.
- Remediation.
- Revalidation.

Each phase must track:

- MITRE tactic.
- MITRE technique.
- Objective.
- Operator.
- Defender.
- Preconditions.
- Expected telemetry.
- Actual telemetry.
- Evidence.
- Detection status.
- Control status.
- Decision.
- Notes.
- Timestamp.
- Attachments.

External attack tools must remain read-only by default.

Any execution connector must use the same authorization, scope, role,
approval, and audit system as the rest of Anaveshak.


======================================================================
PART 27 — STEP 24: BUILD FLOW GOVERNANCE
======================================================================

Lifecycle:

Draft
→ Validated
→ Simulated
→ Peer Reviewed
→ Security Approved
→ Published
→ Active
→ Deprecated
→ Archived

Require renewed approval when changing:

- Target scope.
- Dangerous capability.
- Credential reference.
- Data-egress destination.
- Integration destination.
- Rate limit.
- Exploit or script.
- Custom node version.
- AI model.
- Required role.
- Approval rule.
- Safety control.
- Environment.

Implement:

- Version history.
- Version diff.
- Clone.
- Rollback.
- Environment promotion.
- Ownership.
- Review date.
- Expiry.
- Deprecation.
- Template lineage.
- Dependency analysis.
- Usage statistics.
- Policy-as-code checks.


======================================================================
PART 28 — STEP 25: BUILD CUSTOM NODE SUPPORT SAFELY
======================================================================

Custom nodes must be packaged and registered.

Custom node package must declare:

- Package ID.
- Name.
- Version.
- Publisher.
- Input schema.
- Output schema.
- Configuration schema.
- Permissions.
- Risk class.
- Network access.
- Data classification.
- Runtime.
- Resource limits.
- Timeout.
- Retry policy.
- Evidence types.
- Safety hooks.
- Health check.
- Signature.
- Air-gap support.

Before activation:

1. Verify signature.
2. Scan package.
3. Scan dependencies.
4. Review permissions.
5. Review network access.
6. Review data egress.
7. Review shell or runtime access.
8. Execute sandbox tests.
9. Validate schemas.
10. Approve administratively.
11. Register capability.
12. Record audit event.

Do not allow users to paste arbitrary JavaScript, Python, or shell code
into a node and run it directly.


======================================================================
PART 29 — STEP 26: ADD OBSERVABILITY
======================================================================

Expose metrics for:

- Flow runs.
- Flow duration.
- Flow failures.
- Node failures.
- Node retries.
- Queue time.
- Approval wait time.
- Worker utilization.
- Scope denials.
- Policy denials.
- Kill-switch usage.
- Evidence generated.
- Integration delivery.
- Integration failure.
- Findings created.
- Findings verified.
- Retest success.
- Attack paths discovered.
- Attack paths broken.
- Jira tickets created.
- Duplicate delivery prevented.
- AI recommendations accepted.
- AI recommendations rejected.
- Model performance.
- False positives.
- Retrospectively identified false negatives.

Use Prometheus-compatible metrics.

Use correlation IDs across:

- API request.
- Flow run.
- Node run.
- Worker.
- Engine call.
- Evidence.
- Audit event.
- Integration delivery.


======================================================================
PART 30 — STEP 27: ADD REAL-TIME UI UPDATES
======================================================================

Use a backend-controlled real-time channel.

Preferred:

- WebSocket or Server-Sent Events from the Flow API.
- Internally fed by NATS events.

Do not expose NATS directly to the browser.

Events to stream:

- Run started.
- Node queued.
- Node started.
- Node progress.
- Evidence produced.
- Approval requested.
- Approval resolved.
- Node completed.
- Node failed.
- Retry scheduled.
- Flow paused.
- Flow resumed.
- Flow cancelled.
- Flow completed.
- Kill switch activated.

The frontend must reconnect safely and request missed events by sequence number.


======================================================================
PART 31 — STEP 28: SUPPORT AIR-GAPPED DEPLOYMENT
======================================================================

Every capability must declare air-gap support.

For air-gapped mode:

- No external LLM calls.
- No external telemetry.
- No external analytics.
- No external fonts.
- No CDN-hosted frontend dependencies.
- No runtime package downloads.
- No hidden licence checks.
- No external threat-feed calls during scan execution.
- Imported intelligence packages must be signed.
- Imported templates must be signed.
- Imported custom nodes must be signed.
- External integration nodes must be disabled or redirected internally.
- Simulation must identify unavailable nodes.
- UI must clearly show air-gap mode.

Create offline import flows for:

- NVD.
- CISA KEV.
- OSV.
- Exploit intelligence.
- Custom threat feeds.
- Model artefacts.
- Template packages.
- Custom nodes.


======================================================================
PART 32 — STEP 29: MIGRATE WITHOUT BREAKING ANAVESHAK
======================================================================

Use a gradual migration.

PHASE A
-------

- Read-only graph views.
- No workflow execution.
- Asset graph.
- Finding graph.
- Attack-path graph.
- Evidence lineage.

PHASE B
-------

- Safe orchestration.
- Reconnaissance.
- Reporting.
- Jira.
- Slack.
- Notifications.
- Scheduled scans.

PHASE C
-------

- Web and API testing.
- SAST.
- SCA.
- Cloud.
- Containers.
- Retesting.

PHASE D
-------

- Human-gated authenticated testing.
- Mobile instrumentation.
- Exploit workflows.
- Purple Team.
- Custom nodes.

Keep existing screens operational.

Add feature flags:

- soma_udf_enabled
- soma_udf_execution_enabled
- soma_udf_dangerous_nodes_enabled
- soma_udf_custom_nodes_enabled
- soma_udf_ai_generation_enabled

Allow workspace-level enablement.


======================================================================
PART 33 — STEP 30: TESTING STRATEGY
======================================================================

UNIT TESTS
----------

Test:

- Schema validation.
- Type compatibility.
- State transitions.
- Compiler insertion of safety checks.
- Scope checks.
- Token validation.
- Idempotency.
- Retry decisions.
- Redaction.
- Permission checks.
- Risk classification.

CONTRACT TESTS
--------------

For every adapter:

- Valid input.
- Invalid input.
- Expected output schema.
- Timeout.
- Cancellation.
- Evidence production.
- Audit production.
- Retry behaviour.
- Air-gap behaviour.

INTEGRATION TESTS
-----------------

Test:

- Flow save.
- Flow validation.
- Flow compilation.
- Run start.
- Worker execution.
- Event dispatch.
- Approval.
- Evidence.
- Reporting.
- Cancellation.
- Recovery.

SECURITY TESTS
--------------

Test:

- Browser bypass attempts.
- Direct API misuse.
- Role escalation.
- Scope bypass.
- Token replay.
- Token modification.
- Target substitution.
- Payload substitution.
- Expired approval.
- Secret leakage.
- SSRF through node configuration.
- Command injection.
- Template tampering.
- Custom-node tampering.
- Webhook forgery.
- Duplicate external actions.
- Audit modification attempts.

SAFETY TESTS
------------

Test:

- Out-of-scope target.
- Expired authorization.
- Third-party asset.
- Production target.
- Brute-force threshold.
- Sensitive-data response.
- Credential discovery.
- Kill switch.
- Circuit breaker.
- Worker memory limit.
- Worker time limit.
- Output cap.
- Dangerous retry prevention.

RECOVERY TESTS
--------------

Kill services during:

- Flow compilation.
- Node dispatch.
- Node execution.
- Approval wait.
- Evidence upload.
- Jira creation.
- Report generation.

Verify correct recovery without duplicate unsafe execution.

E2E TESTS
---------

Use realistic full workflows:

- Recon to finding.
- Finding to Jira to fix to retest.
- CISA KEV response.
- Authenticated API test.
- Cloud attack path.
- Purple Team exercise.
- Compliance evidence flow.


======================================================================
PART 34 — ACCEPTANCE CRITERIA
======================================================================

The integration is not complete until all conditions below pass.

1. A user can create a workflow visually.

2. Node types come from the backend capability registry.

3. Every connection is strongly typed.

4. Invalid graphs cannot be published.

5. Every workflow has an immutable version.

6. Every run references an immutable workflow version.

7. Every network action has an authorized-target context.

8. Scope is checked immediately before network execution.

9. Required safety checks cannot be removed.

10. Dangerous actions require backend-controlled approval.

11. Approval tokens are short-lived and action-specific.

12. AI cannot execute dangerous actions.

13. AI cannot approve actions.

14. The browser cannot directly invoke scanners.

15. The browser cannot directly execute shell commands.

16. Runs survive service restarts.

17. External actions are idempotent.

18. Evidence is linked to node runs.

19. Every important action produces an audit event.

20. Every denied action produces an audit event.

21. Flows can be paused.

22. Flows can be cancelled.

23. The kill switch works.

24. Simulation does not touch targets.

25. Historical runs can be replayed.

26. Two runs can be compared.

27. Findings can open as investigation graphs.

28. Assets can open as exposure graphs.

29. Attack-path edges show evidence and confidence.

30. Facts and inferences are visually distinct.

31. Manual procedures can be saved as reusable flows.

32. Reports link back to evidence.

33. Compliance controls link to evidence.

34. Air-gapped deployment works.

35. Large graphs remain usable.

36. Existing Anaveshak functions continue to work.

37. Existing role and workspace boundaries remain enforced.

38. Sensitive values never appear in stored flow JSON.

39. Custom nodes require approval and signature validation.

40. All production templates have automated tests.


======================================================================
PART 35 — DEVELOPMENT ORDER
======================================================================

Follow this order exactly.

MILESTONE 1 — READ-ONLY GRAPH FOUNDATION
----------------------------------------

- XYFlow module.
- Capability-registry read API.
- Asset graph.
- Finding graph.
- Attack-path graph.
- Evidence graph.
- Graph filters.
- Large-graph handling.

MILESTONE 2 — FLOW AUTHORING
----------------------------

- Flow model.
- Node model.
- Edge model.
- Save draft.
- Versioning.
- Typed connections.
- Configuration inspector.
- Validation.

MILESTONE 3 — SAFE EXECUTION FOUNDATION
---------------------------------------

- Compiler.
- Orchestrator.
- NATS.
- Worker contract.
- State machine.
- Run UI.
- Audit.
- Evidence.
- Recovery.
- Cancellation.

MILESTONE 4 — SAFETY AND APPROVALS
----------------------------------

- Scope integration.
- Authorized targets.
- Policy checks.
- Safety service.
- Approval service.
- Confirmation tokens.
- Kill switch.
- Simulation.

MILESTONE 5 — FIRST PRODUCTION FLOW
-----------------------------------

- External Attack Surface to Verified Finding.
- Jira.
- Slack.
- Reporting.
- Scheduled execution.
- End-to-end testing.

MILESTONE 6 — APPLICATION SECURITY
----------------------------------

- Web scan.
- API scan.
- GraphQL.
- WebSocket.
- Browser validation.
- Blind callback.
- AI triage.
- Retesting.

MILESTONE 7 — DEVSECOPS AND CLOUD
---------------------------------

- SAST.
- SCA.
- Secrets.
- CI/CD.
- Cloud.
- Containers.
- Kubernetes.
- IaC drift.

MILESTONE 8 — ADVANCED WORKBENCH
--------------------------------

- Authenticated journeys.
- Manual testing capture.
- Mobile.
- Binary.
- Purple Team.
- Compliance.

MILESTONE 9 — DIFFERENTIATION
-----------------------------

- Attack-Path Breaker.
- Living Threat Model.
- Security Digital Twin.
- Decision Replay.
- Procedure Capture.
- Model lifecycle.
- AI-generated draft workflows.


======================================================================
PART 36 — REQUIRED DEVELOPER DOCUMENTATION
======================================================================

Produce and maintain:

1. architecture.md
2. capability-inventory.md
3. capability-registry.md
4. flow-schema.md
5. node-development-guide.md
6. adapter-development-guide.md
7. flow-compiler.md
8. execution-state-machine.md
9. safety-model.md
10. approval-model.md
11. scope-inheritance.md
12. evidence-model.md
13. audit-model.md
14. custom-node-security.md
15. air-gap-operation.md
16. recovery-and-idempotency.md
17. template-authoring-guide.md
18. frontend-component-guide.md
19. API-reference.md
20. threat-model.md
21. test-plan.md
22. rollout-plan.md
23. operations-runbook.md
24. incident-response-runbook.md
25. kill-switch-runbook.md


======================================================================
PART 37 — FINAL IMPLEMENTATION RULE
======================================================================

For every capability added to SomaUDF, the developer must answer all of
the following before marking it complete:

1. What exact Anaveshak capability does this node represent?

2. What backend adapter does it use?

3. What are its typed inputs?

4. What are its typed outputs?

5. What permissions does it require?

6. What role does it require?

7. Does it access the network?

8. Does it require an authorized target?

9. How is scope checked?

10. Can it alter external state?

11. Can it expose sensitive information?

12. Does it require human approval?

13. Does it support simulation?

14. Is it safe to retry?

15. What is its idempotency strategy?

16. What evidence does it produce?

17. What audit events does it produce?

18. What is its timeout?

19. What are its resource limits?

20. How is it cancelled?

21. What happens if it fails?

22. What happens if the system restarts?

23. Is it supported in an air-gapped deployment?

24. How is its configuration validated?

25. Which automated tests prove it works?

A node is incomplete if any answer is missing.


======================================================================
FINAL OUTCOME
======================================================================

When this integration is complete, SomaUDF must allow Anaveshak to show
and operate the entire security lifecycle as one visible, governed path:

Trigger
→ Authorization
→ Scope
→ Discovery
→ Testing
→ Observation
→ Validation
→ Correlation
→ Attack Path
→ Intelligence
→ Triage
→ Human Decision
→ Remediation
→ Retest
→ Reporting
→ Compliance Evidence
→ Learning

The implementation must make every important outcome traceable:

- What started it.
- Which target was authorized.
- Which scope was applied.
- Which capability ran.
- Which version ran.
- What evidence was produced.
- Which rule or model influenced the result.
- What the AI recommended.
- What a human decided.
- Who approved a dangerous action.
- What remediation occurred.
- Whether the remediation worked.
- What the platform learned.

Do not finish the integration as a workflow editor.

Finish it as Anaveshak’s executable, safety-governed, evidence-backed
security intelligence graph.
```
