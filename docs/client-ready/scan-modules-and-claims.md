# Scan Modules And Safe Claims

Use this file to avoid overclaiming. A buyer will trust honest module status
more than inflated language.

## Claim Levels

- `GA`: safe to position as core production capability.
- `Pilot`: usable in paid pilots with operator review.
- `Beta`: useful, but needs clear limitation note.
- `Experimental`: demo only unless explicitly scoped.

## Module Matrix

| Module | Level | Safe Claim |
| --- | --- | --- |
| Web scanning | Pilot | Discovers and tests authorized web targets with evidence-backed findings (attack-proof/v1 when engines emit). |
| Recon | Pilot | Maps reachable assets/endpoints inside approved scope; passive CT/RDAP/ASN enrichment available. |
| ASM | Pilot | Tracks known external exposure and changes from recon-backed inventory; passive CT/DNS/WHOIS lookup API. |
| Findings workflow | GA | Centralizes evidence, severity, status, comments, and reports; workspace-scoped listing when X-Workspace-Id is set. |
| Reports/export | Pilot | Generates handoff reports; OWASP ASVS / PCI DSS / SOC 2 compliance packs are listable and mappable. |
| SAST | Pilot | Pattern-based code risk findings; optional Semgrep pass when `SIORF_SAST_ENABLE_SEMGREP=true` and CLI is installed. |
| SCA | Pilot | Detects vulnerable dependencies from supported manifests; import-graph reachability when enabled. |
| Secrets scanning | Pilot | Detects likely secrets in uploaded code/artifacts with analyst validation / live-validate hooks. |
| CSPM/IaC | Pilot | Flags common misconfigurations in Terraform, CloudFormation, Helm, and related artifacts. |
| Container scanning | Pilot | Reviews Docker/Kubernetes artifacts and selected image/package risks. |
| Mobile static analysis | Beta | Performs static APK/IPA-focused checks where artifacts are supported. |
| Mobile dynamic (Frida) | Experimental | Gated by `SIORF_MOBILE_DYNAMIC_ENABLED`; returns unavailable when Frida is missing — no fake attach success. |
| Binary analysis | Beta | Static/dynamic-assisted binary inspection; external Ghidra/rizin/objdump adapters report honest PATH availability. |
| AFL fuzz bridge | Experimental | Runs only when `afl-fuzz` is on PATH; coverage feedback + crash minify helpers fail closed when tools missing. |
| Exploit intelligence | Pilot | Correlates findings with exploit intelligence and safe PoC context. |
| PoC execution | Controlled | Admin-gated and must be explicitly authorized. |
| Purple team | Beta | Scenario workflow for controlled exercises; JSON scenario library is listed alongside builtins. |
| Local LLM | Experimental | Optional summarization/assistance; refuses prompts without finding/evidence IDs (fail closed). |
| OIDC SSO | Beta | `/api/v1/auth/oidc/login` when IdP env is configured; login UI shows unavailable on 503. |
| Billing (Stripe) | Experimental | Checkout/webhook routes registered; returns unavailable until Stripe keys are configured. |
| Integrations (Jira/Slack) | Pilot | Sync helpers for finding handoff where connectors are configured. |
| OOB / request smuggling | Beta | Attack-engine helpers for out-of-band correlation and HTTP smuggling probes on authorized targets. |

## Language To Use

Use:

- "Evidence-backed findings."
- "Analyst validation workflow."
- "Private deployment."
- "Authorized target guardrails."
- "Pilot tuning included."
- "Unavailable when dependency missing" (for optional tool bridges).

Avoid:

- "Zero false positives."
- "Fully autonomous hacking."
- "Unlimited exploitation."
- "Finds every vulnerability."
- "Production SaaS."
- Claiming Semgrep/AFL/Frida/Ghidra success when the binary is not installed.

## Buyer-Safe Summary

"Anaveshak provides a broad private security testing workbench. Core workflows
are ready for paid pilots and private deployments, while advanced modules are
clearly labeled where analyst review, optional tooling, or tuning is required."
