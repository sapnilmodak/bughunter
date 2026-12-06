# AI detection assistant

Status: **code and safety rules tested with a test double; no live model was run (BLOCKED).**

* Off unless the workspace enables `ai_enabled` (Phase 3 setting); local Ollama provider.
* Tasks: explain gap, recommend remediation, telemetry requirements, recommend scenarios, suggest mapping, review rule, false-positive analysis, draft Sigma/YARA/Suricata/query, executive summary.
* Context: stored facts only, redacted, bounded, instruction-like text neutralised and flagged.
* Output must be a JSON object with the expected keys; extra keys are discarded. Cited ids outside the context and unknown ATT&CK ids are listed as unverified.
* The only write is a **draft** rule marked AI-generated, with a syntax check. The assistant has no reference to review, deployment, connector, schedule or validation-start operations.
* Every call is stored (`px_ai_runs`): task, model, prompt version `purple-ai/1`, prompt hash, outcome, flags, latency.
* Positive/negative examples returned with a Sigma draft are shown, not automatically added as test cases.
* Pattern-based injection flagging is not complete protection; the structural limits above are what prevent actions.

The UI offers four tasks on a gap; the others are API only.
