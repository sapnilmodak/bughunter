# Proof And Accuracy Plan

The client will ask: "False positives kitne hain?" Answer with a repeatable
validation process, not only confidence.

## Accuracy Positioning

Anaveshak prioritizes evidence-backed findings. Some modules are deterministic
and high-confidence, while others are heuristic and require analyst review.
The platform should be sold with manual validation as part of the paid pilot.

## Validation Method

For every demo or pilot target:

1. Record target version and scan configuration.
2. Run the scan in conservative or standard mode.
3. Export raw findings.
4. Manually validate High and Critical findings first.
5. Mark false positives explicitly.
6. Tune rules/configuration if needed.
7. Export the final client report.

## Metrics To Report

Use these metrics in pilot reports:

- Total findings.
- Validated true positives.
- False positives.
- Needs manual review.
- Critical/high true-positive rate.
- Average remediation confidence.
- Time to triage.

Avoid claiming global false-positive rates until measured across a real sample
set. A good client-safe statement is:

"For this pilot scope, X of Y high-impact findings were manually validated as
true positives."

## Evidence Standard

A finding is report-ready only when it has at least two of:

- Request/response proof.
- File/package/path evidence.
- Version/CVE correlation.
- Reproduction notes.
- Screenshot or log evidence.
- Manual analyst confirmation.
- Remediation mapping.

## Demo Accuracy Table

| Case | Expected | Found | Validated | False Positive | Notes |
| --- | ---: | ---: | ---: | ---: | --- |
| Web app | 8 | TBD | TBD | TBD | Juice Shop/DVWA/WebGoat |
| Code/SCA/secrets | 10 | TBD | TBD | TBD | Demo repository zip |
| Container/CSPM | 6 | TBD | TBD | TBD | Demo IaC/container pack |

Fill this table after running the sample cases. Do not use made-up numbers in
client material.

## False-Positive Handling

For false positives:

- Mark the finding status as false positive.
- Add analyst comment explaining why.
- Capture the condition that caused the signal.
- Add a rule/module tuning note.
- Re-run if tuning changes the result.

## Buyer-Friendly Answer

Use this answer in demos:

"We separate detection from validation. The platform gives evidence, confidence,
and remediation. During a pilot we manually validate high-impact findings,
measure false positives on your application, and tune the modules before
production rollout."

