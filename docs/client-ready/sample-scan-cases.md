# Three Sample Scan Cases

Use these three cases for demos and paid pilots. They give a balanced story:
web app risk, software supply chain risk, and cloud/container posture risk.

## Case 1: Web Application Scan

Purpose: prove end-to-end recon, scanning, findings, triage, and report export.

Recommended demo target:

- OWASP Juice Shop
- DVWA
- WebGoat
- Client-approved staging app

Expected findings to highlight:

- Reflected or stored XSS with clear request/response evidence.
- Missing security headers.
- Weak session or cookie setting.
- IDOR/BOLA style access-control signal if target supports test accounts.

Demo path:

1. Add target under `Authorized Targets`.
2. Run recon or standard web scan.
3. Open scan detail.
4. Filter findings by High/Medium.
5. Open one finding and show evidence.
6. Mark triage status.
7. Export report.

Success criteria:

- Findings include endpoint, evidence, severity, confidence, and remediation.
- Report includes scope, methodology, and remediation.
- No destructive proof is required for the demo.

## Case 2: Code/Supply Chain Scan

Purpose: show value when the client cannot expose a live app.

Recommended artifact:

- Small vulnerable demo repository zip.
- Dependency manifest with known CVE.
- Sample app with intentionally weak code patterns.

Modules:

- SAST
- SCA
- Secrets
- Code audit

Expected findings:

- Vulnerable dependency with CVE and package version.
- Hardcoded test credential or unsafe secret handling.
- SQL/string interpolation pattern.
- Insecure crypto or missing validation pattern.

Demo path:

1. Upload source archive under SAST/SCA/Secrets.
2. Show progress.
3. Open finding detail.
4. Show file path, line/context, recommendation.
5. Export technical report.

Success criteria:

- Each finding maps to a file/package.
- False-positive candidates are clearly marked for review.
- Remediation is actionable.

## Case 3: Cloud/Container Posture Scan

Purpose: show breadth beyond web scanning.

Recommended artifact:

- Dockerfile with root user, broad ports, or weak base image.
- Kubernetes manifest with privileged container.
- Terraform/CloudFormation sample with public exposure.

Modules:

- Container
- CSPM
- SCA

Expected findings:

- Privileged or root container.
- Public ingress/security group exposure.
- Missing resource limits.
- Outdated base image or vulnerable dependency.

Demo path:

1. Upload IaC/container artifact.
2. Open scan result.
3. Show risk grouping by misconfiguration.
4. Export report for platform/cloud team.

Success criteria:

- Findings are explainable to DevOps teams.
- Remediation is direct and platform-specific.
- Limitations are clear for live cloud-provider checks.

## Accuracy Evidence Pack

For every sample case, maintain:

- Target/artifact name and version.
- Expected vulnerability list.
- Actual findings.
- Confirmed true positives.
- False positives and suppressions.
- Screenshots of evidence.
- Exported report.

Store client-safe evidence outside the repo in a release/demo workspace.

