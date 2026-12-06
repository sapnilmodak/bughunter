# Code Audit / Review Standard

When asked to do a "code audit," "security audit," or "code review" on this
project, never rely on raw regex/keyword scanning (grepping for words like
`password`, `secret`, `key`, `mock`, `TODO`). That approach produces mostly
noise and misses real issues. Instead:

1. **Prefer `/security-review` or `/code-review ultra`** for anything
   beyond a quick spot-check — these do context-aware, multi-pass analysis
   instead of pattern matching.
2. **Every finding must be manually verified before being reported**:
   - Read the surrounding code/file to confirm the match is a real issue,
     not a doc string, test fixture, i18n string, HTML `placeholder=""`,
     SQL comment, or intentionally-fake example value.
   - For suspected secrets: check whether the value looks like a real
     credential (high entropy, plausible format) vs. an obvious placeholder
     (`REPLACE_ME`, `your-secret-here`, `sk-abcdefghij...` in test files).
     Check if it's already handled correctly elsewhere in the repo (e.g. if
     `k8s/secret.yaml` uses env-var placeholders correctly, compare other
     config files like `docker-compose*.yml` against that same standard).
   - For "dead code" / "orphaned code" claims: confirm there are truly no
     callers/references anywhere in the repo before reporting.
3. **Do not report a finding unless it is a real, actionable bug or risk.**
   No score, no "X findings" count inflated by false positives. If nothing
   real is found in a category, say so plainly instead of listing noise.
4. **Report format**: for each real finding, state the file/line, what's
   wrong, why it matters (impact), and the concrete fix. Skip severity
   theater (no fake "Honesty Score" style metrics).
