# SIEM detection query languages: what is validated vs. executed (2026-11-25)

This supplements item 13 ("SIEM queries") of `PHASE_6_COMPLETION_REPORT.md`, which recorded: *"OpenSearch `query_string` only; no SPL, KQL, ES\|QL, EQL"*. This note covers what was added
on top of that, and draws one line sharply: **validating a query's syntax is not the same as running it.**

## The only thing that actually executes a query in this platform

| Language | Executes against | How |
|---|---|---|
| Lucene `query_string` | a connector configured as `opensearch` or `elasticsearch` | `siorf.purpleops.connectors.adapters.OpenSearchAdapter.validate_query`/`search` -- real HTTP calls, covered by `tests/purpleops/test_e2e_opensearch.py` against a live OpenSearch container |
| ES\|QL | a connector configured as `elasticsearch` only | `ElasticsearchAdapter._run("esql", ...)` -- `POST /_query`, restricted to the connector's own configured index (`ElasticsearchAdapter._esql`); **unverified against a live Elasticsearch** (see the compatibility matrix) |
| EQL | a connector configured as `elasticsearch` only | `ElasticsearchAdapter._run("eql", ...)` -- `POST /{index}/_eql/search`; same unverified status |

Nothing else in this platform executes a detection query against a live backend. In particular, the five new vendor adapters (Splunk, Sentinel, Defender, CrowdStrike Falcon, Palo Alto,
Fortinet) never execute caller-supplied SPL/KQL/FQL/XML-filter text at all -- every request they send is built server-side from the connector's own configuration and the sync/search time
window (see each adapter's docstring in `siorf/purpleops/connectors/adapters.py`). Splunk's adapter, for example, runs a fixed SPL string (`search index=<configured> | fields <fixed
list>`) that an admin never supplies query text for.

## What's new: `siorf.purpleops.querylang` -- syntax and field-compatibility checking, not execution

Four new, pure-Python modules, one per language, each exposing `validate(query: str, schema: Optional[...] = None) -> dict`:

* `siorf.purpleops.querylang.spl` -- Splunk SPL
* `siorf.purpleops.querylang.kql` -- Kusto Query Language (Sentinel / Log Analytics / Defender advanced hunting)
* `siorf.purpleops.querylang.esql` -- Elasticsearch ES\|QL (a second, standalone syntax check; the connector-backed execution path above is unaffected and unchanged)
* `siorf.purpleops.querylang.eql` -- Elasticsearch/Endgame EQL (likewise standalone from the execution path above)

Every one of them does **tokenizing and structural checking only**:

* SPL: splits the query into `|`-separated stages (respecting quotes/brackets); the first stage is the implicit `search` (free text / `field=value` terms); every later stage's leading
  word must be one of ~60 recognised SPL commands (`stats`, `where`, `table`, `eval`, `rex`, `join`, `tstats`, ...).
* KQL: optional `let` bindings, then a table-name identifier, then `|`-separated stages whose leading word must be one of ~30 recognised KQL operators (`where`, `summarize`, `project`,
  `extend`, `mv-expand`, ...).
* ES\|QL: a source command (`FROM`/`ROW`/`SHOW`) then `|`-separated stages whose leading word must be one of the documented ES\|QL processing commands (`WHERE`, `KEEP`, `DROP`, `STATS`,
  `EVAL`, `SORT`, `DISSECT`, `GROK`, `ENRICH`, `MV_EXPAND`, `LOOKUP`, ...).
* EQL: the three recognised shapes -- a bare `<event_category|any> where <condition>`, or `sequence`/`join`/`sample` with one or more `[ <event query> ]` blocks (`sequence` requires at
  least two), an optional `by <fields>`/`with maxspan=...`, and an optional trailing `until [ <event query> ]`.

All four also check: the query is non-empty and under a length cap, and quotes/brackets are balanced (an unterminated string or an unmatched `(`/`[`/`{` is always rejected).

**Field-compatibility, when a schema is supplied:** every module extracts the field names it can confidently identify from the query text (comparison operands, `by`/`project`/`KEEP`
clauses, etc.) and, if a `schema` (a field list, or a `{"available": {...}}`-shaped payload like a connector's `fields()` result) was passed in, reports any of them that are not in the
schema under `unknown_fields`. This never makes the query itself invalid -- `valid` only reflects syntax -- but the result's `compatible` key is `True` only when the query is syntactically
valid *and* nothing is unknown. A caller that wants "would this detection rule even have any fields to read on this connector" should check `compatible`, not just `valid`.

**What this explicitly does not do:**
* It does not run the query, against this platform's data or anyone else's. It never makes a network call -- the modules import only `re`/`typing` (see
  `tests/purpleops/test_querylang.py::test_nothing_in_this_package_makes_a_network_call`).
* It does not know whether a field that *passes* the schema check actually holds the data an analyst expects, or whether the query would return zero matches, time out, or be refused by
  real backend-specific limits (e.g. Splunk search quotas, KQL query timeouts, Elasticsearch circuit breakers).
* It is not a full language implementation. The command/operator lists are broad but not exhaustive (e.g. Splunk's and KQL's full command sets run into the hundreds across versions); an
  obscure but real command can be rejected as "unknown". This is a heuristic syntax gate for catching obviously broken or incompatible detection-rule text before it is saved, not a
  certified parser.
* Return value never says "runs successfully" -- only `"valid"` (parses) and `"compatible"` (parses and, given a schema, references only known fields).

## The API: one endpoint, extended, not a parallel family

`POST /api/v1/purple-team/connectors/{connector_id}/validate-query` already existed for `language: "lucene" | "esql" | "eql"`, dispatching to a connector's adapter to actually execute a
syntax-check call against OpenSearch/Elasticsearch. It now also accepts `language: "spl" | "kql"`, plus an optional `schema_fields: [...]` list.

`ConnectorService.validate_query` (`siorf/purpleops/connectors/service.py`) decides which path a request takes:

1. If the connector's adapter declares that it executes this language (`adapter.languages`, currently only `lucene`/`esql`/`eql` on `opensearch`/`elasticsearch` connectors) -- the
   existing, real, read-only execution path runs, unchanged.
2. Otherwise, for `spl`/`kql`/`esql`/`eql`, it falls back to `siorf.purpleops.querylang.validate(language, query, schema_fields)` -- the pure syntax/compatibility check above, logged as
   `"<language> syntax check only (not executed by this connector)"`. This lets an analyst check a Splunk or Sentinel detection rule's query text even though neither of those connectors
   ever executes arbitrary query text at all.
3. For any other language on a connector that supports neither path (e.g. asking a `generic_rest` connector to validate `lucene`), the endpoint still refuses with 422, as before.

The `connector_id` in the URL is required (it is the existing endpoint's shape) but, for the fallback path, is not otherwise used -- it only scopes who may call it; no connector state is
read or written for an `spl`/`kql` syntax check.

## Tests

`tests/purpleops/test_querylang.py` -- real assertions, no mocking needed (pure functions): a valid query of each language parses with `errors == []`; a query referencing a field absent
from a supplied schema is flagged in `unknown_fields` with `compatible: False`; a syntactically broken query of each language is rejected with a specific, non-generic error message. All
23 cases passed when run directly (see the completion report for this change for the exact invocation, since the usual `pytest` entry point in this environment is blocked for an unrelated
reason -- `tests/purpleops/conftest.py` pulls in `cryptography`, which Windows Application Control blocks here; the querylang modules themselves need nothing beyond `re`/`typing`).
