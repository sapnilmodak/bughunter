# UI Polish QA

Use this before every client demo. The goal is not decorative polish; the goal
is a calm, predictable operator experience.

## Global Checks

Every page should have:

- Clear loading state.
- Empty state with next action.
- Error state with retry or recovery.
- No overflowing text on laptop screen.
- No raw stack traces in browser.
- No placeholder/demo-only text unless intentionally part of sample data.
- Consistent severity/status colors.
- Primary action visible without hunting.
- Back/navigation path obvious.

## Demo Routes

Check these routes first:

| Route | Must Show |
| --- | --- |
| `/login` | Clean branded login, invalid login error, no dev-only text. |
| `/dashboard` | Risk summary, recent activity, active/recent scans. |
| `/authorized-targets` | Existing target, add target flow, scope notes. |
| `/recon/new` | Target selection, conservative defaults, scope reminder. |
| `/scans/new` | Target context, module choices, safe default scan profile. |
| `/scans` | Completed scan, running scan, empty state. |
| `/scans/[id]` | Progress, findings summary, logs, export path. |
| `/findings` | Filters, severity/status badges, bulk triage. |
| `/findings/[scanId]/[findingIndex]` | Evidence, remediation, comments, related findings. |
| `/reports` | Existing report and generate-report path. |
| `/export` | Export choices and success/error state. |
| `/users` | Admin-only user management. |
| `/settings` | Useful settings, no broken toggles. |
| `/status` | API/system health understandable to client admins. |

## Module Routes

Check at least one successful and one empty/error state for:

- `/sast`
- `/sca`
- `/secrets`
- `/cspm`
- `/container`
- `/mobile`
- `/binary-analysis`
- `/asm`
- `/exploit-intel`
- `/integrations`

## Demo Data Standard

The demo should include:

- One completed web scan.
- One completed upload-based scan.
- One completed IaC/container scan.
- One open high-severity finding.
- One accepted-risk or fixed finding.
- One report export.
- One integration configured or clearly marked unconfigured.

## Browser QA

Test:

- 1366 x 768 laptop viewport.
- 1920 x 1080 desktop viewport.
- Mobile width for login and top-level dashboard only.
- Light/dark mode only if both are supported.

## Copy QA

Replace weak labels:

- "Coming soon" -> hide feature or mark beta.
- "Unknown error" -> actionable error.
- "Submit" -> exact action such as "Start scan" or "Generate report".
- "No data" -> next step such as "Create your first authorized target".

## Final Demo Pass

Run through the full demo script without opening dev tools or terminal. If a
page needs explanation to make sense, improve the state/copy before the call.

