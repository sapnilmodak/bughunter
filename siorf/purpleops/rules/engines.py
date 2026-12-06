"""Rule engines. Each exposes `compile(content)` -> report and `test(content, case)` -> result. An engine that is not installed raises EngineUnavailable: a rule is then NOT validated (never assumed
good). Submitted rules are untrusted: size limits, no includes, no script keywords, and YARA/Suricata run in child processes with CPU, memory and wall-clock limits."""
from __future__ import annotations

import base64
import ipaddress
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional

from siorf.binary_analysis.internal_re import _scan_pattern, scan_rules

MAX_RULE_BYTES = 100_000
MAX_SAMPLE_BYTES = 5 * 1024 * 1024
FORMATS = ("sigma", "yara", "suricata", "opensearch", "esql", "eql", "platform_native")
QUERY_LANGUAGE = {"opensearch": "lucene", "esql": "esql", "eql": "eql"}      # validated and tested through a connector
CASE_KINDS = {"sigma": ("events",), "yara": ("text", "file_b64"), "suricata": ("pcap_b64",), "opensearch": ("query_window",), "esql": ("query_window",), "eql": ("query_window",),
              "platform_native": ("text", "file_b64")}
TECH = re.compile(r"^T\d{4}(\.\d{3})?$")


class RuleError(ValueError):
    """The rule (or sample) is invalid."""


class EngineUnavailable(RuntimeError):
    pass


def _check_size(content: str) -> None:
    if not content or not content.strip():
        raise RuleError("rule content is empty")
    if len(content.encode()) > MAX_RULE_BYTES:
        raise RuleError("rule content is larger than 100 KB")


def _limits(cpu: int, mem: int):
    def apply():                                                       # pragma: no cover (runs in the child)
        import resource
        resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
        if mem:
            resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
        resource.setrlimit(resource.RLIMIT_FSIZE, (64 * 1024 * 1024,) * 2)
    return apply if os.name == "posix" else None


# ====================================================================== Sigma
class SigmaEngine:
    name = "sigma"
    BACKEND = "opensearch-lucene"

    def _lib(self):
        try:
            import sigma.collection  # noqa: F401
            import yaml  # noqa: F401
        except ImportError:
            raise EngineUnavailable("pySigma is not installed")

    def version(self) -> str:
        from importlib.metadata import version
        return f"pySigma {version('pysigma')}"

    def _parse(self, content: str):
        self._lib()
        _check_size(content)
        import yaml
        from sigma.collection import SigmaCollection
        from sigma.rule import SigmaRule
        try:
            if any(isinstance(e, yaml.events.AliasEvent) for e in yaml.parse(content, Loader=yaml.SafeLoader)):
                raise RuleError("YAML aliases are not accepted")
            # pySigma's own YAML handling assumes a mapping document and can raise a raw, confusing
            # AttributeError/TypeError (e.g. "'str' object has no attribute 'get'") when given YAML that
            # parses but isn't shaped like one - most often AI-drafted "rule" text that is plain prose or
            # a single scalar, not Sigma YAML at all. Catch that shape mismatch here with a clear message
            # before it ever reaches the library.
            loaded = yaml.safe_load(content)
            if not isinstance(loaded, dict):
                raise RuleError(f"not a Sigma rule: the content must be a YAML mapping (title/logsource/detection/...), not a {type(loaded).__name__}")
            col = SigmaCollection.from_yaml(content)
        except RuleError:
            raise
        except Exception as exc:
            raise RuleError(f"{type(exc).__name__}: {exc}"[:600])
        if len(col.rules) != 1 or not isinstance(col.rules[0], SigmaRule):
            raise RuleError("exactly one Sigma detection rule per entry is supported (correlation and multi-document rules are not)")
        rule = col.rules[0]
        if rule.errors:
            raise RuleError("; ".join(str(e) for e in rule.errors)[:600])
        try:
            trees = [c.parsed for c in rule.detection.parsed_condition]
        except Exception as exc:
            raise RuleError(f"invalid detection condition: {exc}"[:600])
        return rule, trees

    def compile(self, content: str) -> Dict[str, Any]:
        rule, _ = self._parse(content)
        ls = rule.logsource
        if not (ls.category or ls.product or ls.service):
            raise RuleError("logsource needs a category, product or service")
        meta = {"title": rule.title, "description": rule.description, "level": rule.level.name.lower() if rule.level else None, "author": rule.author,
                "logsource": {k: v for k, v in (("category", ls.category), ("product", ls.product), ("service", ls.service)) if v},
                "techniques": [t.name.upper() for t in rule.tags if t.namespace == "attack" and TECH.match(t.name.upper())]}
        conversion: Dict[str, Any] = {"backend": self.BACKEND, "supported": False, "queries": [], "limitations": ["no field-mapping pipeline is applied: field names must match the target index",
                                                                                                               "only the OpenSearch Lucene backend is offered; other SIEM query languages are not converted"]}
        try:
            from sigma.backends.opensearch import OpensearchLuceneBackend
            conversion["queries"] = [str(q) for q in OpensearchLuceneBackend().convert_rule(self._parse(content)[0])]
            conversion["supported"] = True
        except ImportError:
            conversion["error"] = "the OpenSearch backend is not installed"
        except Exception as exc:
            conversion["error"] = f"cannot be converted: {type(exc).__name__}: {exc}"[:600]
        return {"engine": self.version(), "metadata": meta, "conversion": conversion}

    # local evaluation of the parsed condition tree
    @staticmethod
    def _values(event: Any, field: str) -> List[Any]:
        found: List[Any] = []

        def walk(node: Any, parts: List[str]):
            if isinstance(node, list):
                for n in node:
                    walk(n, parts)
                return
            if not parts:
                found.append(node)
                return
            if isinstance(node, dict):
                joined = ".".join(parts).lower()
                for k, v in node.items():
                    if str(k).lower() == joined:
                        walk(v, [])
                        return
                for k, v in node.items():
                    if str(k).lower() == parts[0].lower():
                        walk(v, parts[1:])
        walk(event, field.split("."))
        return found

    @staticmethod
    def _regex(value: Any, cased: bool):
        from sigma.types import SpecialChars
        out = "".join(re.escape(p) if isinstance(p, str) else ".*" if p == SpecialChars.WILDCARD_MULTI else "." if p == SpecialChars.WILDCARD_SINGLE else _unsupported("placeholder") for p in value.s)
        return re.compile(r"\A" + out + r"\Z", re.S if cased else re.S | re.I)

    def _match_value(self, v: Any, candidates: List[Any]) -> bool:
        from sigma import types as t
        if isinstance(v, t.SigmaNull):
            return not candidates or any(c is None for c in candidates)
        if isinstance(v, getattr(t, "SigmaExists", ())):
            return bool(candidates) == bool(v.exists)
        if isinstance(v, t.SigmaString):
            rx = self._regex(v, isinstance(v, getattr(t, "SigmaCasedString", ())))
            return any(c is not None and not isinstance(c, dict) and rx.match(str(c)) for c in candidates)
        if isinstance(v, t.SigmaNumber):
            return any(str(c) == str(v.number) for c in candidates)
        if isinstance(v, t.SigmaBool):
            return any(str(c).lower() == str(v.boolean).lower() for c in candidates)
        if isinstance(v, t.SigmaRegularExpression):
            flags = 0
            for f in getattr(v, "flags", set()):
                flags |= {"IGNORECASE": re.I, "MULTILINE": re.M, "DOTALL": re.S}.get(getattr(f, "name", ""), 0)
            pattern = str(v.regexp)
            if len(pattern) > 500 or re.search(r"\([^)]*[+*][^)]*\)[+*{]", pattern):
                raise RuleError("regular expression is too complex to evaluate safely")
            return any(c is not None and re.search(pattern, str(c)[:10000], flags) for c in candidates)
        if isinstance(v, t.SigmaCIDRExpression):
            net = ipaddress.ip_network(str(v.cidr), strict=False)
            for c in candidates:
                try:
                    if ipaddress.ip_address(str(c)) in net:
                        return True
                except ValueError:
                    pass
            return False
        if isinstance(v, t.SigmaCompareExpression):
            op, n = v.op.name, float(str(v.number.number))
            for c in candidates:
                try:
                    x = float(c)
                except (TypeError, ValueError):
                    continue
                if {"LT": x < n, "LTE": x <= n, "GT": x > n, "GTE": x >= n}[op]:
                    return True
            return False
        return _unsupported(type(v).__name__)

    def _eval(self, node: Any, event: Dict[str, Any]) -> bool:
        from sigma import conditions as c
        if isinstance(node, c.ConditionAND):
            return all(self._eval(a, event) for a in node.args)
        if isinstance(node, c.ConditionOR):
            return any(self._eval(a, event) for a in node.args)
        if isinstance(node, c.ConditionNOT):
            return not self._eval(node.args[0], event)
        if isinstance(node, c.ConditionFieldEqualsValueExpression):
            return self._match_value(node.value, self._values(event, node.field))
        if isinstance(node, c.ConditionValueExpression):                # keyword search over every string in the event
            strings: List[Any] = []

            def walk(n: Any):
                if isinstance(n, dict):
                    for x in n.values():
                        walk(x)
                elif isinstance(n, list):
                    for x in n:
                        walk(x)
                else:
                    strings.append(n)
            walk(event)
            from sigma.types import SigmaString
            if isinstance(node.value, SigmaString):
                body = self._regex(node.value, False).pattern[2:-2]
                return any(re.search(body, str(s), re.I | re.S) for s in strings)
            return self._match_value(node.value, strings)
        return _unsupported(type(node).__name__)

    def test(self, content: str, case: Dict[str, Any]) -> Dict[str, Any]:
        _, trees = self._parse(content)
        events = case["data"]
        if not isinstance(events, list) or not events or len(events) > 2000 or not all(isinstance(e, dict) for e in events):
            raise RuleError("a sigma test case holds a list of 1-2000 JSON events")
        hits = [i for i, e in enumerate(events) if any(self._eval(t, e) for t in trees)]
        return {"matched": bool(hits), "matched_events": hits[:100], "events": len(events), "evaluator": "anaveshak local evaluator over the pySigma condition tree"}


def _unsupported(what: str):
    raise RuleError(f"local evaluation does not support {what}; test this rule against the target SIEM instead")


# ====================================================================== YARA
_YARA_CHILD = r"""
import base64, json, sys
import yara
req = json.load(sys.stdin)
try:
    rules = yara.compile(source=req["rule"], includes=False)
    out = {"ok": True, "rules": [{"name": r.identifier, "tags": list(r.tags), "meta": {k: str(v)[:500] for k, v in r.meta.items()}} for r in rules]}
    if req.get("data") is not None:
        out["matches"] = [{"rule": m.rule, "tags": list(m.tags), "strings": sorted({s.identifier for s in m.strings})[:50]} for m in rules.match(data=base64.b64decode(req["data"]), timeout=req["timeout"])]
except yara.TimeoutError:
    out = {"ok": False, "timeout": True, "error": "YARA scan timed out"}
except Exception as exc:
    out = {"ok": False, "error": f"{type(exc).__name__}: {exc}"[:600]}
print(json.dumps(out))
"""


class YaraEngine:
    name = "yara"

    def version(self) -> str:
        try:
            import yara
        except ImportError:
            raise EngineUnavailable("yara-python is not installed")
        return f"YARA {yara.__version__}"

    def _run(self, content: str, data: Optional[bytes], timeout: int = 10) -> Dict[str, Any]:
        self.version()
        _check_size(content)
        if re.search(r'^\s*include\s+"', content, re.M):
            raise RuleError("include directives are not allowed")
        if re.search(r'^\s*import\s+"(cuckoo|console|magic)"', content, re.M):
            raise RuleError("this YARA module is not allowed")
        req = {"rule": content, "data": base64.b64encode(data).decode() if data is not None else None, "timeout": timeout}
        try:
            p = subprocess.run([sys.executable, "-I", "-c", _YARA_CHILD], input=json.dumps(req), capture_output=True, text=True, timeout=timeout + 10, preexec_fn=_limits(timeout + 5, 1024 * 1024 * 1024), env={})
        except subprocess.TimeoutExpired:
            raise RuleError("YARA evaluation timed out")
        try:
            out = json.loads(p.stdout)
        except ValueError:
            raise RuleError(f"YARA evaluation was terminated (exit {p.returncode}); resource limit exceeded")
        if not out.get("ok"):
            raise RuleError(out.get("error", "YARA failed"))
        return out

    def compile(self, content: str) -> Dict[str, Any]:
        out = self._run(content, None)
        if not out["rules"]:
            raise RuleError("no rule found")
        meta = out["rules"][0]["meta"]
        techs = sorted({t.upper() for r in out["rules"] for v in r["meta"].values() for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", v)})
        return {"engine": self.version(), "metadata": {"rules": out["rules"], "description": meta.get("description"), "author": meta.get("author"), "techniques": techs}}

    def test(self, content: str, case: Dict[str, Any]) -> Dict[str, Any]:
        if case["kind"] == "text":
            if not isinstance(case["data"], str):
                raise RuleError("a text case holds a string")
            data = case["data"].encode()
        else:
            data = _b64(case["data"])
        if len(data) > MAX_SAMPLE_BYTES:
            raise RuleError("sample is larger than 5 MB")
        out = self._run(content, data)
        return {"matched": bool(out["matches"]), "matches": out["matches"], "sample_bytes": len(data)}


def _b64(v: Any) -> bytes:
    try:
        raw = base64.b64decode(str(v), validate=True)
    except Exception:
        raise RuleError("sample must be base64")
    if not raw or len(raw) > MAX_SAMPLE_BYTES:
        raise RuleError("sample must be 1 byte to 5 MB")
    return raw


# ====================================================================== Suricata
_ACTIONS = ("alert", "drop", "pass", "reject", "rejectsrc", "rejectdst", "rejectboth")
_OPTION = re.compile(r'\s*([\w.]+)\s*(?::\s*((?:"(?:\\.|[^"\\])*"|[^;])*))?;')


def parse_suricata(content: str) -> List[Dict[str, Any]]:
    _check_size(content)
    rules, sids = [], set()
    for n, line in enumerate(content.replace("\\\r\n", "").replace("\\\n", "").splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^(\w+)\s+([\w-]+)\s+(.+?)\s*\((.*)\)\s*$", line)
        if not m or m.group(1) not in _ACTIONS:
            raise RuleError(f"line {n}: not a Suricata rule")
        body, opts, pos = m.group(4).strip(), [], 0
        while pos < len(body):
            o = _OPTION.match(body, pos)
            if not o:
                raise RuleError(f"line {n}: cannot parse the options near '{body[pos:pos + 40]}' (is a ';' missing?)")
            opts.append((o.group(1).lower(), (o.group(2) or "").strip()))
            pos = o.end()
        d = dict(opts)
        banned = [k for k, v in opts if k in ("lua", "luajit", "filestore") or (k in ("dataset", "datarep", "filemd5", "filesha1", "filesha256"))]
        if banned:
            raise RuleError(f"line {n}: keyword '{banned[0]}' reads or runs files and is not allowed")
        if not d.get("sid", "").isdigit():
            raise RuleError(f"line {n}: every rule needs a numeric sid")
        sid = int(d["sid"])
        if sid in sids:
            raise RuleError(f"line {n}: duplicate sid {sid}")
        sids.add(sid)
        meta = d.get("metadata", "")
        rules.append({"sid": sid, "rev": int(d["rev"]) if d.get("rev", "").isdigit() else 1, "msg": d.get("msg", "").strip('"'), "action": m.group(1), "protocol": m.group(2),
                      "flowbits": [v for k, v in opts if k == "flowbits"], "techniques": sorted({t.upper() for t in re.findall(r"mitre_technique_id\s+(T\d{4}(?:\.\d{3})?)", meta, re.I)})})
    if not rules:
        raise RuleError("no rule found")
    if len(rules) > 200:
        raise RuleError("at most 200 rules per entry")
    setters = {f.split(",")[1].strip() for r in rules for f in r["flowbits"] if f.startswith(("set,", "toggle,"))}
    for r in rules:
        for f in r["flowbits"]:
            if f.startswith(("isset,", "isnotset,")) and f.split(",")[1].strip() not in setters:
                raise RuleError(f"sid {r['sid']} depends on flowbit '{f.split(',')[1].strip()}' which no rule in this entry sets")
    return rules


class SuricataEngine:
    name = "suricata"

    def __init__(self, binary: Optional[str] = None, config: Optional[str] = None):
        self.binary = binary or os.getenv("SURICATA_BIN") or shutil.which("suricata")
        self.config = config or os.getenv("SURICATA_CONFIG", "/etc/suricata/suricata.yaml")

    def version(self) -> str:
        if not self.binary or not os.path.exists(self.config):
            raise EngineUnavailable("suricata is not installed on this host")
        p = subprocess.run([self.binary, "-V"], capture_output=True, text=True, timeout=30)
        m = re.search(r"version (\S+)", p.stdout)
        return f"Suricata {m.group(1) if m else 'unknown'}"

    def _exec(self, args: List[str], timeout: int) -> subprocess.CompletedProcess:
        try:
            return subprocess.run([self.binary, "-c", self.config, *args], capture_output=True, text=True, timeout=timeout, preexec_fn=_limits(timeout, 0))
        except subprocess.TimeoutExpired:
            raise RuleError("Suricata timed out")

    def compile(self, content: str) -> Dict[str, Any]:
        parsed = parse_suricata(content)
        version = self.version()
        with tempfile.TemporaryDirectory(prefix="px-suri-") as d:
            path = os.path.join(d, "r.rules")
            with open(path, "w", encoding="utf-8") as f:
                f.write(content + "\n")
            p = self._exec(["-T", "-S", path, "-l", d], 90)
            log = p.stdout + p.stderr
            errors = [ln for ln in log.splitlines() if re.search(r"<Error>|^E:|\bError:", ln)]
            if p.returncode != 0 or errors:
                raise RuleError(("Suricata rejected the rules: " + " | ".join(errors or log.splitlines()[-5:])).replace(d, "")[:900])
        return {"engine": version, "metadata": {"rules": parsed, "techniques": sorted({t for r in parsed for t in r["techniques"]})}}

    def test(self, content: str, case: Dict[str, Any]) -> Dict[str, Any]:
        parsed = parse_suricata(content)
        self.version()
        pcap = _b64(case["data"])
        if pcap[:4] not in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a"):
            raise RuleError("sample is not a pcap or pcapng file")
        with tempfile.TemporaryDirectory(prefix="px-suri-") as d:
            rules, cap = os.path.join(d, "r.rules"), os.path.join(d, "c.pcap")
            with open(rules, "w", encoding="utf-8") as f:
                f.write(content + "\n")
            with open(cap, "wb") as f:
                f.write(pcap)
            p = self._exec(["-r", cap, "-S", rules, "-l", d, "-k", "none", "--runmode", "single"], 120)
            eve = os.path.join(d, "eve.json")
            if p.returncode != 0 or not os.path.exists(eve):
                raise RuleError(("Suricata could not process the capture: " + (p.stderr or p.stdout)[-600:]).replace(d, ""))
            alerts = []
            with open(eve, encoding="utf-8", errors="replace") as f:
                for line in f:
                    try:
                        e = json.loads(line)
                    except ValueError:
                        continue
                    if e.get("event_type") == "alert":
                        alerts.append({k: e.get(k) for k in ("timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto")} | {"sid": e["alert"]["signature_id"], "signature": e["alert"].get("signature")})
        sids = {r["sid"] for r in parsed}
        alerts = [a for a in alerts if a["sid"] in sids]
        return {"matched": bool(alerts), "alerts": alerts[:100], "alert_count": len(alerts)}


# =========================================================== Platform-native
_PN_SEVERITIES = ("info", "low", "medium", "high", "critical")
_PN_FIELDS = {"name", "strings", "condition", "tag", "severity"}
_PN_COND_BARE_N = re.compile(r"^\d+$")
_PN_COND_N_OF = re.compile(r"^\d+\s+of\s+them$")
_PN_COND_N_M = re.compile(r"^\d+\s*/\s*\d+$")


class PlatformNativeEngine:
    """SIORF's own dependency-free string/hex/regex detection-rule format, evaluated by
    siorf.binary_analysis.internal_re.scan_rules. Distinct from real YARA (format "yara",
    which runs actual yara-python): no third-party library is involved and rule content
    here is a JSON object (one rule), not YARA source text."""

    name = "platform_native"

    def version(self) -> str:
        return "SIORF platform-native rules (internal_re.scan_rules)"

    def _load_rule(self, content: str) -> Dict[str, Any]:
        _check_size(content)
        try:
            rule = json.loads(content)
        except ValueError as exc:
            raise RuleError(f"content must be a single JSON object: {exc}"[:600])
        if not isinstance(rule, dict):
            raise RuleError(f"exactly one platform-native rule per entry is supported: content must be a JSON object, not a {type(rule).__name__}")
        extra = set(rule) - _PN_FIELDS
        if extra:
            raise RuleError(f"unknown field(s) in rule: {', '.join(sorted(extra))}")
        name = rule.get("name", "unnamed")
        if not isinstance(name, str) or not name.strip():
            raise RuleError("name must be a non-empty string")
        patterns = rule.get("strings")
        if not isinstance(patterns, list) or not patterns:
            raise RuleError("strings must be a non-empty list of string/hex/regex patterns")
        if len(patterns) > 200:
            raise RuleError("at most 200 patterns per rule")
        for idx, pat in enumerate(patterns):
            if isinstance(pat, dict):
                val = pat.get("value", pat.get("pattern"))
                if not isinstance(val, str) or not val.strip():
                    raise RuleError(f"pattern #{idx + 1} needs a non-empty string 'value'")
                raw = val
            elif isinstance(pat, str) and pat.strip():
                raw = pat
            else:
                raise RuleError(f"pattern #{idx + 1} must be a non-empty string, or an object with a string 'value'")
            try:
                hit = _scan_pattern(b"", pat)          # reuse internal_re's own pattern-kind detection/validation
            except Exception as exc:
                raise RuleError(f"pattern #{idx + 1} is not a valid string/hex/regex pattern: {exc}"[:300])
            if hit["type"] == "hex":
                # _scan_pattern swallows a bad bytes.fromhex() and silently treats it as a
                # never-matching pattern instead of raising; surface that failure here.
                try:
                    bytes.fromhex(re.sub(r"\s+", "", raw.strip("{}")))
                except ValueError as exc:
                    raise RuleError(f"pattern #{idx + 1} is not valid hex: {exc}")
        condition = str(rule.get("condition", "any")).strip().lower()
        if condition in ("any", "all", "none") or _PN_COND_N_OF.match(condition) or _PN_COND_N_M.match(condition):
            pass
        elif _PN_COND_BARE_N.match(condition):
            condition = f"{condition} of them"        # shorthand for the "N of them" quantifier scan_rules implements
        else:
            raise RuleError("condition must be 'any', 'all', 'none', an integer count, 'N of them', or 'N/M'")
        severity = rule.get("severity", "info")
        if severity not in _PN_SEVERITIES:
            raise RuleError(f"severity must be one of {list(_PN_SEVERITIES)}")
        tag = rule.get("tag")
        if tag is not None and not isinstance(tag, str):
            raise RuleError("tag must be a string")
        return {"name": name.strip()[:200], "strings": patterns, "condition": condition, "tag": tag, "severity": severity}

    def compile(self, content: str) -> Dict[str, Any]:
        rule = self._load_rule(content)
        techniques = sorted({t.upper() for t in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", rule.get("tag") or "", re.I)})
        return {"engine": self.version(), "metadata": {"rule": rule, "techniques": techniques}}

    def test(self, content: str, case: Dict[str, Any]) -> Dict[str, Any]:
        rule = self._load_rule(content)
        if case["kind"] == "text":
            if not isinstance(case["data"], str):
                raise RuleError("a text case holds a string")
            data = case["data"].encode()
        else:
            data = _b64(case["data"])
        if len(data) > MAX_SAMPLE_BYTES:
            raise RuleError("sample is larger than 5 MB")
        out = scan_rules(data, [rule])
        return {"matched": out["matched"], "matches": out["matches"], "sample_bytes": len(data)}


class QueryEngine:
    """Native SIEM query text. Syntax and execution can only be checked against a live connector, so offline compilation is refused rather than assumed."""
    name = "siem_query"

    def version(self) -> str:
        return "executed by the connected SIEM"

    def compile(self, content: str) -> Dict[str, Any]:
        raise EngineUnavailable("a SIEM query is validated through an OpenSearch connector (validate with connector_id)")

    def test(self, content: str, case: Dict[str, Any]) -> Dict[str, Any]:
        raise EngineUnavailable("SIEM queries are tested through a connector")


def engine_for(fmt: str):
    return {"sigma": SigmaEngine, "yara": YaraEngine, "suricata": SuricataEngine, "opensearch": QueryEngine, "esql": QueryEngine, "eql": QueryEngine,
            "platform_native": PlatformNativeEngine}[fmt]()
