"""Uploaded test and coverage reports: parsing, redaction, coverage-to-inventory mapping and comparison.

Nothing here executes tests or code, opens a path named inside a report, or resolves anything external. Input is untrusted:

* XML (JUnit, Cobertura) is read with the standard-library expat parser. A DOCTYPE is rejected outright, so no DTD, entity
  or external reference can ever be declared; element count and nesting depth are bounded while parsing.
* JSON (coverage.py) and lcov text are bounded by file size and by file/line counts.
* Every string kept from a report is redacted (see ``redact_text``) and length-bounded before it is stored.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple
from xml.parsers import expat

from siorf.intelligence.normalize import redact as _evidence_redact

MB = 1024 * 1024
MAX_JUNIT_FILES = 5
MAX_COVERAGE_FILES = 3
MAX_JUNIT_BYTES = 10 * MB            # per file
MAX_COVERAGE_BYTES = 20 * MB         # per file
MAX_UPLOAD_BYTES = 40 * MB           # all files of one upload together
MAX_XML_ELEMENTS = 500_000           # per XML file
MAX_XML_DEPTH = 100
MAX_TEST_CASES = 50_000              # per upload
MAX_STORED_FAILURES = 500
MAX_COVERED_FILES = 20_000
MAX_LINE_ENTRIES = 3_000_000
MAX_LINE_NUMBER = 10_000_000
MAX_NAME = 300
MAX_PATH = 500
MAX_MESSAGE = 2000                   # stored characters of a failure message
_RAW_MESSAGE = 4000                  # characters of a message that are looked at at all (bounds redaction work)
MAX_REPORTS_PER_RUN = 50

FAILING = ("f", "e")
_STATUS_RANK = {"s": 0, "p": 1, "f": 2, "e": 3}      # a test listed twice (re-run, teardown error) keeps its worst outcome
_STATUS_NAME = {"p": "passed", "f": "failed", "e": "error", "s": "skipped"}


class ReportError(ValueError):
    def __init__(self, message: str, status_code: int = 422):
        super().__init__(message)
        self.status_code = status_code


# ---- redaction -------------------------------------------------------------
# The platform's evidence redaction (intelligence.normalize.redact), plus shapes common in test output that it does not cover.
# Repetitions are bounded so that hostile input cannot make a pattern backtrack for long.
_BEFORE: List[Tuple[re.Pattern, str]] = [
    # "Authorization: Basic xxx": must run first, or only the scheme word would be masked and the credential kept.
    (re.compile(r"(?i)\b(authorization[\"']?\s{0,5}[:=]\s{0,5}[\"']?)(?:bearer|basic|token|apikey)\s{1,5}[^\s\"',;]{4,500}"), r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(basic\s{1,5})[A-Za-z0-9+/]{12,500}={0,2}"), r"\1[REDACTED]"),
]
_AFTER: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----(?:(?!-----END).)*\Z", re.S), "[REDACTED PRIVATE KEY]"),   # unterminated block
    (re.compile(r"(\b[a-zA-Z][a-zA-Z0-9+.\-]{0,20}://[^\s/:@'\"]{0,200}:)[^\s/@'\"]{1,200}(?=@)"), r"\1[REDACTED]"),   # URL password
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_\-]{20,}|AIza[A-Za-z0-9_\-]{30,})"),
     "[REDACTED TOKEN]"),
    # DB_PASSWORD=..., "api_key": "...", client-secret: ...
    (re.compile(r"(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|cookie)[A-Za-z0-9_\-]{0,40}[\"']?\s{0,5}[=:]\s{0,5})"
                r"(?!\[REDACTED)(\"[^\"\n]{0,500}\"|'[^'\n]{0,500}'|[^\s,;&\"'\)\]\}]{1,500})"), r"\1[REDACTED]"),
]
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")


def redact_text(value: str, limit: int) -> Tuple[str, bool]:
    """(redacted and bounded text, whether anything was cut off)."""
    raw = _CONTROL.sub(" ", value or "")
    cut = len(raw) > _RAW_MESSAGE
    s = raw[:_RAW_MESSAGE]
    for pattern, repl in _BEFORE:
        s = pattern.sub(repl, s)
    s = _evidence_redact(s)
    for pattern, repl in _AFTER:
        s = pattern.sub(repl, s)
    if cut:
        s = s[:-200]                 # a secret split by the raw cut may not match any pattern: never keep the tail
    if len(s) > limit:
        return s[:limit] + "...[TRUNCATED]", True
    return s, cut


def _clean(value: Optional[str], limit: int = MAX_NAME) -> str:
    return redact_text((value or "").strip(), limit)[0]


# ---- hardened XML ----------------------------------------------------------
def _parse_xml(data: bytes, label: str, start: Callable[[str, Dict[str, str], int], None], end: Callable[[str], None],
               text: Optional[Callable[[str], None]] = None) -> None:
    parser = expat.ParserCreate()
    state = {"elements": 0, "depth": 0}

    def forbidden(*_: Any) -> None:
        raise ReportError(f"{label}: XML with a DOCTYPE, entity declaration or external reference is not accepted. "
                          "Remove the <!DOCTYPE ...> line (or upload lcov / coverage.py JSON instead) and try again.")

    def on_start(name: str, attrs: Dict[str, str]) -> None:
        state["elements"] += 1
        state["depth"] += 1
        if state["elements"] > MAX_XML_ELEMENTS:
            raise ReportError(f"{label}: more than {MAX_XML_ELEMENTS} XML elements", 413)
        if state["depth"] > MAX_XML_DEPTH:
            raise ReportError(f"{label}: XML is nested deeper than {MAX_XML_DEPTH} levels")
        start(name, attrs, state["depth"])

    def on_end(name: str) -> None:
        state["depth"] -= 1
        end(name)

    parser.StartDoctypeDeclHandler = forbidden
    parser.EntityDeclHandler = forbidden
    parser.UnparsedEntityDeclHandler = forbidden
    parser.ExternalEntityRefHandler = forbidden
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    parser.StartElementHandler = on_start
    parser.EndElementHandler = on_end
    if text:
        parser.buffer_text = True
        parser.CharacterDataHandler = text
    try:
        parser.Parse(data, True)
    except ReportError:
        raise
    except (expat.ExpatError, ValueError, LookupError) as exc:        # LookupError: unknown encoding declared
        raise ReportError(f"{label}: not well-formed XML ({str(exc)[:120]})") from exc


# ---- JUnit -----------------------------------------------------------------
def _seconds(value: Optional[str]) -> Optional[float]:
    try:
        f = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return None
    return f if math.isfinite(f) and 0 <= f < 1e9 else None


def case_key(suite: str, classname: str, name: str) -> str:
    """Identity of a test across reports, derived only from redacted values."""
    return hashlib.sha256(json.dumps(["" if classname else suite, classname, name]).encode("utf-8")).hexdigest()[:24]


def parse_junit(files: List[Tuple[str, bytes]]) -> Dict[str, Any]:
    """Parse one or more JUnit XML documents into totals, failing tests and an outcome per test. Totals are counted from the
    <testcase> elements themselves; the summary attributes a report declares about itself are not trusted."""
    totals = {"tests": 0, "passed": 0, "failed": 0, "errors": 0, "skipped": 0}
    duration = 0.0
    timed = 0
    failures: List[Dict[str, Any]] = []
    failing_seen = 0
    outcomes: Dict[str, str] = {}
    warnings: List[str] = []

    for label, data in files:
        suites: List[Tuple[int, str]] = []
        case: Optional[Dict[str, Any]] = None
        capture: Optional[List[str]] = None
        captured = [0]
        found = [0]

        def start(tag: str, attrs: Dict[str, str], depth: int) -> None:
            nonlocal case, capture
            if depth == 1 and tag not in ("testsuites", "testsuite"):
                raise ReportError(f"{label}: not a JUnit XML report (root element is <{_clean(tag, 40)}>, expected <testsuites> or <testsuite>)")
            if tag == "testsuite":
                suites.append((depth, attrs.get("name", "")[:_RAW_MESSAGE]))
            elif tag == "testcase" and case is None:
                case = {"depth": depth, "name": attrs.get("name", ""), "classname": attrs.get("classname", ""), "file": attrs.get("file", ""),
                        "time": _seconds(attrs.get("time")), "status": "p", "message": "", "type": "", "text": []}
            elif case is not None and depth == case["depth"] + 1 and tag in ("failure", "error", "skipped"):
                code = {"failure": "f", "error": "e", "skipped": "s"}[tag]
                # failure outranks error on the same element; either outranks skipped
                if code == "f" or (code == "e" and case["status"] != "f") or (code == "s" and case["status"] == "p"):
                    case["status"] = code
                    if code != "s":
                        case["message"], case["type"] = attrs.get("message", "")[:_RAW_MESSAGE + 1], attrs.get("type", "")[:MAX_NAME]
                        case["text"] = []
                        capture, captured[0] = case["text"], 0

        def end(tag: str) -> None:
            nonlocal case, capture, duration, timed, failing_seen
            if tag in ("failure", "error"):
                capture = None
            elif tag == "testsuite" and suites:
                suites.pop()
            elif tag == "testcase" and case is not None:
                c, case = case, None
                found[0] += 1
                totals["tests"] += 1
                if totals["tests"] > MAX_TEST_CASES:
                    raise ReportError(f"More than {MAX_TEST_CASES} test cases in one upload", 413)
                code = c["status"]
                totals[{"p": "passed", "f": "failed", "e": "errors", "s": "skipped"}[code]] += 1
                if c["time"] is not None:
                    duration += c["time"]
                    timed += 1
                suite = _clean(suites[-1][1] if suites else "")
                classname, name = _clean(c["classname"]), _clean(c["name"])
                key = case_key(suite, classname, name)
                if key not in outcomes or _STATUS_RANK[code] > _STATUS_RANK[outcomes[key]]:
                    outcomes[key] = code
                if code in FAILING:
                    failing_seen += 1
                    if len(failures) < MAX_STORED_FAILURES:
                        body = "".join(c["text"]).strip()
                        head = c["message"].strip()
                        raw = head if not body or body == head else (f"{head}\n{body}" if head else body)
                        message, truncated = redact_text(raw, MAX_MESSAGE)
                        failures.append({"key": key, "status": _STATUS_NAME[code], "name": name, "classname": classname, "suite": suite,
                                         "file": _clean(c["file"], MAX_PATH) or None, "type": _clean(c["type"]) or None,
                                         "message": message, "message_truncated": truncated})

        def chars(chunk: str) -> None:
            if capture is not None and captured[0] <= _RAW_MESSAGE:
                piece = chunk[:_RAW_MESSAGE + 1 - captured[0]]
                capture.append(piece)
                captured[0] += len(piece)

        _parse_xml(data, label, start, end, chars)
        if not found[0]:
            warnings.append(f"{label} contains no <testcase> elements.")

    if failing_seen > len(failures):
        warnings.append(f"{failing_seen} tests failed or errored; only the first {MAX_STORED_FAILURES} are listed (totals count all of them).")
    if totals["tests"] > len(outcomes):
        warnings.append(f"{totals['tests'] - len(outcomes)} test case entries repeat an earlier test name; comparisons use the worst outcome per name.")
    totals["duration_seconds"] = round(duration, 3) if timed else None
    return {"totals": totals, "failures": failures, "outcomes": outcomes, "warnings": warnings}


# ---- coverage --------------------------------------------------------------
def normalize_path(path: str) -> str:
    """A report path reduced to forward-slash segments for matching. It is only ever compared as text, never opened."""
    p = _CONTROL.sub("", (path or "").strip()).replace("\\", "/")[:MAX_PATH]
    p = re.sub(r"^[A-Za-z]:", "", p)
    return "/".join(s for s in p.split("/") if s not in ("", "."))


class _Coverage:
    """Line coverage per reported path, merged across files (a line is covered if any report covered it)."""

    def __init__(self) -> None:
        self.lines: Dict[str, Tuple[Set[int], Set[int]]] = {}       # path -> (measured, covered)
        self.counts: Dict[str, Tuple[int, int]] = {}                # path -> (measured, covered) when only counts are given
        self.alternates: Dict[str, Set[str]] = {}                   # path -> the same file prefixed by a declared source root
        self.entries = 0

    def file(self, path: str) -> Optional[str]:
        p = normalize_path(path)
        if not p:
            return None
        p = _clean(p, MAX_PATH)
        if p not in self.alternates:
            if len(self.alternates) >= MAX_COVERED_FILES:
                raise ReportError(f"Coverage reports name more than {MAX_COVERED_FILES} files", 413)
            self.alternates[p] = set()
        return p

    def line(self, path: str, number: int, covered: bool) -> None:
        if not 0 < number <= MAX_LINE_NUMBER:
            return
        self.entries += 1
        if self.entries > MAX_LINE_ENTRIES:
            raise ReportError(f"Coverage reports contain more than {MAX_LINE_ENTRIES} line entries", 413)
        measured, hit = self.lines.setdefault(path, (set(), set()))
        measured.add(number)
        if covered:
            hit.add(number)

    def count(self, path: str, measured: int, covered: int) -> None:
        if 0 <= covered <= measured <= MAX_LINE_NUMBER:
            old = self.counts.get(path, (0, 0))
            self.counts[path] = max(old, (measured, covered))

    def result(self) -> List[Dict[str, Any]]:
        out = []
        for path in sorted(self.alternates):
            if path in self.lines:
                measured, covered = len(self.lines[path][0]), len(self.lines[path][1])
            else:
                measured, covered = self.counts.get(path, (0, 0))
            out.append({"path": path, "lines": measured, "covered": covered, "alternates": sorted(self.alternates[path])[:5]})
        return out


def percent(covered: int, lines: int) -> Optional[float]:
    """None (unknown) when nothing was measured: never a made-up 0 or 100."""
    return round(100.0 * covered / lines, 2) if lines else None


def _int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


def _cobertura(cov: _Coverage, label: str, data: bytes) -> None:
    sources: List[str] = []
    buf: Optional[List[str]] = None
    current: List[Tuple[int, str]] = []
    classes = [0]

    def start(tag: str, attrs: Dict[str, str], depth: int) -> None:
        nonlocal buf
        if depth == 1 and tag != "coverage":
            raise ReportError(f"{label}: not a Cobertura report (root element is <{_clean(tag, 40)}>, expected <coverage>)")
        if tag == "source" and len(sources) < 20:
            buf = []
        elif tag == "class":
            path = cov.file(attrs.get("filename", ""))
            if path:
                classes[0] += 1
                current.append((depth, path))
                raw = attrs.get("filename", "").replace("\\", "/")
                if not raw.startswith("/") and not re.match(r"^[A-Za-z]:", raw):
                    for src in sources:
                        full = _clean(normalize_path(f"{src}/{raw}"), MAX_PATH)
                        if full != path and len(cov.alternates[path]) < 5:
                            cov.alternates[path].add(full)
        elif tag == "line" and current:
            number, hits = _int(attrs.get("number")), _int(attrs.get("hits"))
            if number is not None and hits is not None:
                cov.line(current[-1][1], number, hits > 0)

    def end(tag: str) -> None:
        nonlocal buf
        if tag == "source" and buf is not None:
            value = "".join(buf).strip()[:MAX_PATH]
            if value:
                sources.append(value)
            buf = None
        elif tag == "class" and current:
            current.pop()

    def chars(chunk: str) -> None:
        if buf is not None and sum(map(len, buf)) < MAX_PATH:
            buf.append(chunk[:MAX_PATH])

    _parse_xml(data, label, start, end, chars)
    if not classes[0]:
        raise ReportError(f"{label}: the Cobertura report lists no files")


def _coverage_json(cov: _Coverage, label: str, data: bytes) -> None:
    try:
        doc = json.loads(data.decode("utf-8-sig"))
    except (ValueError, RecursionError, MemoryError) as exc:
        raise ReportError(f"{label}: not valid JSON") from exc
    files = doc.get("files") if isinstance(doc, dict) else None
    if not isinstance(files, dict) or not files:
        raise ReportError(f"{label}: not a coverage.py JSON report (expected a non-empty 'files' object, as written by 'coverage json')")
    usable = 0
    for raw_path, info in files.items():
        if not isinstance(info, dict):
            continue
        executed, missing, summary = info.get("executed_lines"), info.get("missing_lines"), info.get("summary")
        if isinstance(executed, list) and isinstance(missing, list):
            path = cov.file(str(raw_path))
            if not path:
                continue
            for numbers, hit in ((executed, True), (missing, False)):
                for n in numbers:
                    if type(n) is int:
                        cov.line(path, n, hit)
            usable += 1
        elif isinstance(summary, dict) and type(summary.get("num_statements")) is int and type(summary.get("covered_lines")) is int:
            path = cov.file(str(raw_path))
            if not path:
                continue
            cov.count(path, summary["num_statements"], summary["covered_lines"])
            usable += 1
    if not usable:
        raise ReportError(f"{label}: the 'files' object has no line data")


def _lcov(cov: _Coverage, label: str, data: bytes) -> None:
    path: Optional[str] = None
    had_lines = False
    found = hit = None
    records = 0
    for line in data.decode("utf-8-sig", "replace").splitlines():
        line = line.strip()
        if line.startswith("SF:"):
            path, had_lines, found, hit = cov.file(line[3:]), False, None, None
        elif path is None:
            continue
        elif line.startswith("DA:"):
            parts = line[3:].split(",")
            number, hits = (_int(parts[0]), _int(parts[1])) if len(parts) >= 2 else (None, None)
            if number is not None and hits is not None:
                cov.line(path, number, hits > 0)
                had_lines = True
        elif line.startswith("LF:"):
            found = _int(line[3:])
        elif line.startswith("LH:"):
            hit = _int(line[3:])
        elif line == "end_of_record":
            if not had_lines and found is not None and hit is not None:
                cov.count(path, found, hit)
            records += 1
            path = None
    if not records:
        raise ReportError(f"{label}: not an lcov report (no complete 'SF: ... end_of_record' record)")


def coverage_format(data: bytes) -> str:
    head = data[:4096].lstrip(b"\xef\xbb\xbf \t\r\n")
    if head.startswith(b"{"):
        return "coverage.py-json"
    if head.startswith((b"<", b"\xff\xfe", b"\xfe\xff", b"\x00<")):
        return "cobertura-xml"
    return "lcov"


def parse_coverage(files: List[Tuple[str, bytes]]) -> Dict[str, Any]:
    cov = _Coverage()
    formats = []
    for label, data in files:
        fmt = coverage_format(data)
        {"coverage.py-json": _coverage_json, "cobertura-xml": _cobertura, "lcov": _lcov}[fmt](cov, label, data)
        formats.append(fmt)
    rows = cov.result()
    lines, covered = sum(r["lines"] for r in rows), sum(r["covered"] for r in rows)
    return {"formats": formats, "lines": lines, "covered": covered, "percent": percent(covered, lines), "files": rows}


# ---- mapping to the inventory ----------------------------------------------
def map_coverage(rows: List[Dict[str, Any]], inventory: Iterable[str]) -> List[Dict[str, Any]]:
    """Attach ``inventory_path`` to each coverage row when exactly one inventoried file can be meant.

    1. The reported path equals an inventoried path.
    2. Otherwise whole-segment suffix match, in either direction (report relative to a sub-directory such as ``api/x.py``, or
       absolute such as ``/app/siorf/api/x.py``). The shorter side needs at least two segments: a bare file name matches nothing.
    Several candidates, or two report files claiming one inventoried file, are reported as ambiguous and mapped to nothing.
    """
    known = set(inventory)
    suffixes: Dict[str, Set[str]] = {}
    for path in known:
        parts = path.split("/")
        for i in range(1, len(parts) - 1):
            suffixes.setdefault("/".join(parts[i:]), set()).add(path)
    mapped: List[Dict[str, Any]] = []
    for row in rows:
        variants = [row["path"], *row.get("alternates", [])]
        found = {v for v in variants if v in known}
        if not found:
            for v in variants:
                parts = v.split("/")
                if len(parts) >= 2:
                    found |= suffixes.get(v, set())
                    found |= {s for s in ("/".join(parts[i:]) for i in range(1, len(parts) - 1)) if s in known}
        mapped.append({"path": row["path"], "lines": row["lines"], "covered": row["covered"], "percent": percent(row["covered"], row["lines"]),
                       "inventory_path": next(iter(found)) if len(found) == 1 else None,
                       "match": "unambiguous" if len(found) == 1 else "ambiguous" if found else "not_in_inventory",
                       "candidates": sorted(found)[:10] if len(found) > 1 else []})
    claims: Dict[str, int] = {}
    for m in mapped:
        if m["inventory_path"]:
            claims[m["inventory_path"]] = claims.get(m["inventory_path"], 0) + 1
    for m in mapped:
        if m["inventory_path"] and claims[m["inventory_path"]] > 1:
            m.update(candidates=[m["inventory_path"]], inventory_path=None, match="ambiguous")
    return mapped


def router_coverage(mapped: List[Dict[str, Any]], routers: Iterable[str]) -> List[Dict[str, Any]]:
    """One row per inventoried router. ``no_data`` means the uploaded report says nothing about it, not that it is untested."""
    by_path = {m["inventory_path"]: m for m in mapped if m["inventory_path"]}
    contested = {c for m in mapped if m["match"] == "ambiguous" for c in m["candidates"]}
    out = []
    for router in sorted(set(routers)):
        m = by_path.get(router)
        if m and m["lines"]:
            out.append({"router_file": router, "state": "has_data", "lines": m["lines"], "covered": m["covered"], "percent": m["percent"], "report_path": m["path"]})
        else:
            out.append({"router_file": router, "state": "ambiguous" if router in contested else "no_data", "lines": None, "covered": None,
                        "percent": None, "report_path": m["path"] if m else None})
    return out


# ---- comparison ------------------------------------------------------------
def compare(current: Dict[str, Any], previous: Dict[str, Any]) -> Dict[str, Any]:
    """Differences between two reports, each given as {"outcomes": {key: code}, "failures": [...]}.
    A test is only "fixed" when the newer report shows it passing; absence from a report fixes nothing."""
    cur, old = current["outcomes"], previous["outcomes"]
    names = {f["key"]: f for f in previous["failures"]}
    names.update({f["key"]: f for f in current["failures"]})
    groups: Dict[str, List[str]] = {k: [] for k in ("newly_failing", "failing_not_in_previous", "fixed", "still_failing",
                                                    "previously_failing_now_skipped", "previously_failing_not_in_report")}
    for key, code in cur.items():
        before = old.get(key)
        if code in FAILING:
            groups["failing_not_in_previous" if before is None else "still_failing" if before in FAILING else "newly_failing"].append(key)
        elif before in FAILING:
            groups["fixed" if code == "p" else "previously_failing_now_skipped"].append(key)
    groups["previously_failing_not_in_report"] = [k for k, v in old.items() if v in FAILING and k not in cur]
    out: Dict[str, Any] = {}
    for group, keys in groups.items():
        listed = [{k: names[key][k] for k in ("name", "classname", "file")} for key in keys if key in names]
        out[group] = {"count": len(keys), "tests": sorted(listed, key=lambda t: (t["classname"], t["name"]))[:MAX_STORED_FAILURES]}
    out["tests_added"] = sum(1 for k in cur if k not in old)
    out["tests_removed"] = sum(1 for k in old if k not in cur)
    return out
