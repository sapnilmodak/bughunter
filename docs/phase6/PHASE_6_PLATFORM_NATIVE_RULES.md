# Platform-native rules (`format = "platform_native"`)

Closes the one remaining gap in row 9 of the completion report ("existing
platform-native rules not integrated"): SIORF already ships a dependency-free,
YARA-like string/hex/regex scanner — `siorf.binary_analysis.internal_re.scan_rules`
(used by binary analysis today) — that was never registered as a detection-rule
format. `PlatformNativeEngine` in `siorf/purpleops/rules/engines.py` wires it in
alongside Sigma, YARA, Suricata and the SIEM query formats, with no new
dependency and no schema change.

## Why `"platform_native"`, and why `internal_re.scan_rules` and not `scanner_modules`

* The format name is picked to match the completion report's own wording
  ("existing platform-native detection rules") and the CLAUDE.md brief that
  requested this slice. A search of the codebase before this change found no
  other existing term for this concept, so `"platform_native"` is new but not
  a collision.
* `siorf/scanner_modules/catalog.py`'s `SCANNER_MODULES` is a catalog of
  *offensive* scanning tools (nuclei, sqlmap, etc.) invoked against a target —
  it has nothing to do with detection rules and is untouched by this change.
* `internal_re.scan_rules(data: bytes, rules: List[Dict])` is a real, already
  shipped, dependency-free string/hex/regex rule engine with its own
  any/all/none/"N of them"/"N/M" condition language (see
  `_scan_pattern`/`_pattern_id`/`_evaluate_rule_condition` in
  `siorf/binary_analysis/internal_re.py`). It is genuinely distinct from real
  YARA (format `"yara"`, which shells out to actual `yara-python`): no
  third-party binary or library is involved, and the rule "source" is a JSON
  object, not YARA syntax. `internal_re.py` itself was not modified — the new
  engine only imports and calls `scan_rules`/`_scan_pattern`.

## Content shape

A `platform_native` rule's `content` column is a JSON-encoded string holding
**exactly one** rule object (the same one-rule-per-entry rule Sigma already
follows, enforced in `PlatformNativeEngine._load_rule`):

```json
{
  "name": "synthetic_marker",
  "strings": ["ANAVESHAK-TEST-MARKER"],
  "condition": "any",
  "tag": "T1027",
  "severity": "medium"
}
```

* `name` — optional, non-empty string (defaults to `"unnamed"`, as `scan_rules`
  itself does).
* `strings` — required, non-empty list (max 200) of patterns. Each entry is
  either a plain string (treated as a literal ASCII byte string, or as hex if
  wrapped in `{ }`, or as regex if wrapped in `/ /` — exactly `scan_rules`'s
  own convention) or an object `{"value": "...", "type": "string"|"hex"|"regex",
  "nocase": bool, "wide": bool}`. Every pattern is validated by calling
  `internal_re._scan_pattern` itself (against an empty byte string, which is
  enough to trigger a regex-compile error) rather than re-implementing its
  parsing; the one exception is hex, because `_scan_pattern` silently treats
  malformed hex as a pattern that can never match instead of raising, so
  `PlatformNativeEngine` does an explicit `bytes.fromhex()` check to turn that
  into a rejected rule at compile time.
* `condition` — `"any"` (default), `"all"`, `"none"`, `"<N> of them"`,
  `"<N>/<M>"`, or a bare integer `"<N>"` as shorthand for `"<N> of them"` (the
  engine rewrites the shorthand before calling `scan_rules`, since
  `_evaluate_rule_condition` only recognizes the full `"N of them"` phrase —
  a bare number passed straight through would silently behave like `"any"`).
  Anything else is rejected.
* `tag` — optional free-text string.
* `severity` — optional, one of `info|low|medium|high|critical` (default
  `"info"`, matching `scan_rules`'s own default).

Any field outside this set, a non-object/array body, more than one rule
(e.g. a JSON array), a missing/empty `strings`, an unknown `condition`, or an
unknown `severity` is rejected with a `RuleError` (surfaced by the API as a
422 through `RuleService.validate`/`create`), never a raw exception.

## MITRE ATT&CK extraction

Implemented, narrowly: `compile()` scans only the rule's `tag` field for
tokens matching `\bT\d{4}(?:\.\d{3})?\b` (case-insensitive, same regex
`YaraEngine` uses on its YARA `meta` values) and reports them, upper-cased and
de-duplicated, as `metadata.techniques`. The `name` field and the pattern
values themselves are **not** scanned for technique IDs.

## Testing

Test cases follow YARA's convention exactly (`CASE_KINDS["platform_native"] =
("text", "file_b64")`): a case is either a plain-text string or base64-encoded
bytes, scanned directly via `scan_rules(data, [rule])`. `test()` returns
`{"matched": ..., "matches": ..., "sample_bytes": ...}`, the same shape
`YaraEngine.test` returns.

## What this does NOT cover

* No conversion to any SIEM query language — this format only ever runs
  through `scan_rules` locally (compile-time validation and case-based
  testing), the same way YARA rules do. There is no "backend" concept for it
  the way Sigma has an OpenSearch Lucene backend.
* No sandboxed child process. Unlike the YARA engine, pattern matching here
  is pure Python regex/substring search over in-process bytes with a 5 MB
  sample cap and a 200-pattern cap — there is no interpreter to sandbox
  because there is no bytecode VM involved (unlike real YARA rules, which can
  express much more and so run in a resource-limited child process).
* No scanning of stored evidence/binary-analysis artifacts from the rule
  registry — as with YARA, the only corpus is the rule's own test-case list
  (at most 50 cases per rule).
* The Detection Engineering Studio frontend was not touched. Its rule-format
  picker is a plain string input/dropdown driven by whatever the API accepts
  (the API's `RuleBody.format` field is an unconstrained `str`, not a fixed
  enum — see below), so a `platform_native` rule can already be created
  through the existing UI without a frontend change; a dedicated dropdown
  entry and syntax-highlighted JSON editor for this format would be a
  reasonable follow-up but are not required for rules of this format to work
  end-to-end today.
