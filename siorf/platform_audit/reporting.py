"""Report assembly for the platform audit: 18 required sections, CSV inventories and a PDF renderer.

Pure functions over data already collected in the audit tables. Nothing here reads the repository, so a report can
only contain what the audit actually recorded; sections with no data say so instead of being omitted or invented.
"""
from __future__ import annotations

import csv
import io
from collections import Counter
from typing import Any, Dict, List

SECTION_ORDER = [
    ("executive_summary", "1. Executive Summary"), ("architecture_overview", "2. Architecture Overview"),
    ("technology_stack", "3. Technology Stack"), ("frontend_inventory", "4. Frontend Inventory"),
    ("backend_inventory", "5. Backend Inventory"), ("api_inventory", "6. API Inventory"),
    ("database_architecture", "7. Database Architecture"), ("security_engine_inventory", "8. Security Engine Inventory"),
    ("attack_graph_assessment", "9. Attack Graph Assessment"), ("purple_team_assessment", "10. Purple Team Assessment"),
    ("authentication_assessment", "11. Authentication and Authorization Assessment"), ("test_coverage", "12. Test Coverage"),
    ("technical_debt", "13. Technical Debt"), ("security_findings", "14. Security Findings"),
    ("missing_capabilities", "15. Missing Capabilities"), ("recommendations", "16. Recommendations"),
    ("verification_evidence", "17. Verification Evidence"), ("limitations", "18. Limitations and Assumptions"),
]

LIMITATIONS = [
    "Discovery is static: repository code was parsed, never imported or executed, and no live database or network target was contacted.",
    "Test pass/fail counts are unknown (null), not zero: Phase 0 does not execute the test suites.",
    "Route-level auth findings are INFERRED: middleware or router-include-level protection is invisible to static analysis.",
    "Items marked VERIFIED_MANUAL come from a reviewed register of code-review conclusions (read and traced, not dynamically exploited); they become STALE_REVIEW automatically when a cited file changes.",
    "Relationships are classified VERIFIED / INFERRED / UNVERIFIED / SIMULATED_RELATIONSHIP; INFERRED ones rest on naming conventions or string equality.",
    "The Attack Graph and Purple Team assessments describe code present in the repository; their engines were not run against any target.",
    "Dependency vulnerabilities were not assessed (no SCA was run), and file-upload handling and tenant isolation were not audited in depth.",
]


def _by_sev(findings: List[Dict[str, Any]]) -> Dict[str, int]:
    return dict(Counter(f["severity"] for f in findings))


def build_sections(d: Dict[str, Any]) -> Dict[str, Any]:
    """d: run, stages, summary, apis, tables, relationships, items (kind -> rows with .data), findings, evidence_stats."""
    items = d["items"]
    it = lambda k: items.get(k, [])  # noqa: E731
    findings = [f for f in d["findings"] if f["kind"] == "finding"]
    debt = [f for f in d["findings"] if f["kind"] == "technical_debt"]
    open_f = [f for f in findings if f["status"] == "open"]
    s = d["summary"]
    assess = {a["key"]: a["data"] for a in it("assessment")}

    deps = Counter(x["data"]["ecosystem"] for x in it("dependency"))
    rel_by = Counter((r["rel_type"], r["basis"]) for r in d["relationships"])
    apis = d["apis"]
    protected = sum(1 for a in apis if a["auth_required"])

    missing = []
    for key, a in assess.items():
        for ft in a.get("features", []):
            if ft["status"] in ("MISSING", "PARTIALLY_IMPLEMENTED"):
                missing.append({"area": a.get("title", key), "capability": ft["name"], "status": ft["status"], "notes": ft.get("notes", "")})
    for m in it("frontend_module"):
        if m["status"] in ("UI_ONLY", "BROKEN"):
            missing.append({"area": "Frontend", "capability": m["name"], "status": m["status"], "notes": "no API client" if m["status"] == "UI_ONLY" else "unresolved API import"})
    no_test = [e["name"] for e in it("engine") if not e["data"].get("test_files")]
    for n in no_test:
        missing.append({"area": "Test coverage", "capability": f"tests for engine '{n}'", "status": "MISSING", "notes": "no tests/<engine>/ files found by convention"})

    recs, seen = [], set()
    for f in sorted(open_f + [x for x in debt if x["status"] == "open"], key=lambda x: x["severity_rank"]):
        key = (f.get("remediation") or "").strip()
        if key and key not in seen:
            seen.add(key)
            recs.append({"severity": f["severity"], "finding": f["title"], "action": key, "verification": f["verification_status"]})

    stale = [f["title"] for f in d["findings"] if f["verification_status"] == "STALE_REVIEW"]
    ev = d["evidence_stats"]
    sections: Dict[str, Any] = {
        "executive_summary": {
            "run_status": d["run"]["status"], "scope": d["run"]["scope_root"],
            "headline": [f"{s.get('api_endpoints', 0)} API endpoints across {s.get('backend_services', 0)} routers, {s.get('database_tables', 0)} tables, "
                         f"{s.get('engines', 0)} engines, {s.get('frontend_modules', 0)} frontend modules.",
                         f"{len(open_f)} open security findings {_by_sev(open_f)}; {len([x for x in debt if x['status'] == 'open'])} open technical-debt items.",
                         f"{s.get('unauthenticated_api_endpoints', 0)} of {len(apis)} endpoints declare no in-code auth (inferred; see limitations).",
                         "Test pass/fail is unknown: tests were discovered, not executed.",
                         f"{len(stale)} reviewed item(s) are stale and need re-review." if stale else "All reviewed items match the current code."],
            "top_findings": [{"severity": f["severity"], "title": f["title"], "verification": f["verification_status"]} for f in sorted(open_f, key=lambda x: x["severity_rank"])[:8]],
        },
        "architecture_overview": {
            "components": {"frontend_modules": len(it("frontend_module")), "backend_routers": len(it("backend_service")), "engines": len(it("engine")),
                           "middleware": len(it("middleware")), "worker_classes": len(it("worker")), "agent_classes": len(it("agent")),
                           "in_process_background_task_files": len(it("background_task_site")), "error_handlers": len(it("error_handler"))},
            "relationships": [{"type": t, "basis": b, "count": n} for (t, b), n in sorted(rel_by.items())],
            "deployment": [x["data"] for x in it("deployment")],
        },
        "technology_stack": {"repository": [x["data"] for x in it("repository")], "dependencies_by_ecosystem": dict(deps),
                             "databases": [x["data"].get("engines") for x in it("database")],
                             "dockerfiles": [{"file": x["key"], "final_user": x["data"].get("final_user"), "base_images": x["data"].get("base_images")} for x in it("deployment") if x["data"].get("type") == "dockerfiles"],
                             "dependencies": [{"ecosystem": x["data"]["ecosystem"], "name": x["name"], "spec": x["data"].get("spec")} for x in it("dependency")]},
        "frontend_inventory": [{"name": m["name"], "route": m["data"].get("route"), "status": m["status"], "api_clients": m["data"].get("api_clients"), "test_files": len(m["data"].get("test_files", []))} for m in it("frontend_module")],
        "backend_inventory": {"routers": [{"name": x["name"], "file": x["key"], **{k: x["data"].get(k) for k in ("endpoint_count", "unauthenticated_endpoints", "permissions")}} for x in it("backend_service")],
                              "middleware": [x["data"] for x in it("middleware")], "worker_classes": [x["data"] for x in it("worker")],
                              "agent_classes": [x["data"] for x in it("agent")], "background_task_sites": [{k: x["data"].get(k) for k in ("file", "count")} for x in it("background_task_site")],
                              "error_handlers": [x["data"] for x in it("error_handler")]},
        "api_inventory": {"total": len(apis), "with_in_code_auth": protected, "without_in_code_auth": len(apis) - protected,
                          "endpoints": [{k: a[k] for k in ("method", "path", "router_file", "handler", "auth_required", "permission", "has_response_model")} for a in apis]},
        "database_architecture": {"inventory": [x["data"] for x in it("database")],
                                  "tables": [{"name": t["name"], "defined_in": t["defined_in"], "in_alembic": bool(t["in_alembic"]), "columns": len(t["data"].get("columns", [])),
                                              "primary_key": t["data"].get("primary_key"), "foreign_keys": t["data"].get("foreign_keys"), "indexes": [i["name"] for i in t["data"].get("indexes", [])]} for t in d["tables"]],
                                  "relationships": [{k: r[k] for k in ("src_key", "dst_key", "basis")} for r in d["relationships"] if r["rel_type"] == "foreign_key"],
                                  "migrations": [x["data"] for x in it("migration")]},
        "security_engine_inventory": {"engines": [{**{k: x["data"].get(k) for k in ("category", "source_path", "lines_of_code", "api_router", "frontend_module", "test_files")}, "name": x["name"], "status": x["status"]} for x in it("engine")],
                                      "yaml_test_library": [x["data"] for x in it("module_library")]},
        "attack_graph_assessment": assess.get("attack_graph") or {"note": "No reviewed assessment present in this run."},
        "purple_team_assessment": assess.get("purple_team") or {"note": "No reviewed assessment present in this run."},
        "authentication_assessment": {"controls": assess.get("auth_controls") or {"note": "No reviewed assessment present in this run."},
                                      "findings": [{"severity": f["severity"], "title": f["title"], "verification": f["verification_status"], "status": f["status"]} for f in findings if (f.get("component") or "") in ("authentication", "api-security", "integrations")]},
        "test_coverage": {"test_files": s.get("test_files"), "tests_discovered": s.get("tests_discovered"), "tests_statically_skipped": s.get("tests_statically_skipped"),
                          "tests_passing": None, "tests_failing": None, "note": "Not executed in Phase 0; null means unknown.",
                          "engines_without_tests": no_test, "per_engine": [{"engine": e["name"], "test_files": e["data"].get("test_files", 0)} for e in it("engine")]},
        "technical_debt": [{k: f[k] for k in ("title", "severity", "component", "description", "impact", "remediation", "verification_status", "status")} for f in debt],
        "security_findings": [{k: f[k] for k in ("title", "severity", "component", "source_path", "description", "impact", "remediation", "verification_status", "status")} for f in findings],
        "missing_capabilities": missing,
        "recommendations": recs,
        "verification_evidence": {"evidence_records": ev["total"], "by_type": ev["by_type"], "by_verification_status": ev["by_status"], "stale_reviews": stale,
                                  "stages": [{k: st[k] for k in ("name", "status", "duration_ms", "retry_count", "item_count", "error")} for st in d["stages"]]},
        "limitations": LIMITATIONS,
    }
    return sections


CSV_INVENTORIES = {
    "apis": (["method", "path", "router_file", "handler", "auth_required", "permission"], lambda s: s["api_inventory"]["endpoints"]),
    "tables": (["name", "defined_in", "in_alembic", "columns"], lambda s: s["database_architecture"]["tables"]),
    "findings": (["severity", "title", "component", "verification_status", "status"], lambda s: s["security_findings"] + s["technical_debt"]),
    "frontend": (["name", "route", "status", "test_files"], lambda s: s["frontend_inventory"]),
    "engines": (["name", "category", "source_path", "lines_of_code", "test_files", "status"], lambda s: s["security_engine_inventory"]["engines"]),
}


def _csv_safe(v: Any) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


def render_csv(sections: Dict[str, Any], inventory: str) -> str:
    if inventory not in CSV_INVENTORIES:
        raise ValueError(f"unknown inventory '{inventory}'; choose from {sorted(CSV_INVENTORIES)}")
    cols, rows_fn = CSV_INVENTORIES[inventory]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    for r in rows_fn(sections):
        w.writerow([_csv_safe(r.get(c)) for c in cols])
    return buf.getvalue()


def render_pdf(body: Dict[str, Any]) -> bytes:
    """Render the report with reportlab. Raises ImportError if reportlab is missing (callers must not fake a PDF)."""
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from xml.sax.saxutils import escape

    st = getSampleStyleSheet()
    small = ParagraphStyle("small", parent=st["BodyText"], fontSize=8, leading=10)
    cell = ParagraphStyle("cell", parent=st["BodyText"], fontSize=7, leading=8.5)
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=15 * mm, rightMargin=15 * mm, topMargin=15 * mm, bottomMargin=15 * mm,
                            title="ANAVESHAK Platform Audit", author="ANAVESHAK Platform Audit")
    P = lambda t, style=None: Paragraph(escape(str(t))[:3000], style or st["BodyText"])  # noqa: E731
    story: List[Any] = [P("ANAVESHAK Platform Audit Report", st["Title"]),
                        P(f"Run {body['run']['run_id']} | status {body['run']['status']} | scope {body['run']['scope_root']}", small),
                        P("Verified facts and inferred findings are labelled. Tests were not executed; counts marked 'unknown' are not zero.", small), Spacer(1, 6)]

    def table(rows: List[List[Any]], widths: List[float], limit: int = 40) -> None:
        if len(rows) <= 1:
            story.append(P("(none recorded)", small))
            return
        data = [[Paragraph(escape(str(c))[:300], cell) for c in r] for r in rows[:limit + 1]]
        t = Table(data, colWidths=[w * mm for w in widths], repeatRows=1)
        t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#E8EEF7")), ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#B8C4D6")), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
        story.append(t)
        if len(rows) - 1 > limit:
            story.append(P(f"... {len(rows) - 1 - limit} more rows; the JSON/CSV export contains the full list.", small))

    sec = body["sections"]
    for key, title in SECTION_ORDER:
        story += [Spacer(1, 8), P(title, st["Heading2"])]
        v = sec[key]
        if key == "executive_summary":
            for h in v["headline"]:
                story.append(P("- " + h))
            table([["Severity", "Finding", "Verification"]] + [[f["severity"], f["title"], f["verification"]] for f in v["top_findings"]], [22, 120, 38])
        elif key == "architecture_overview":
            table([["Component", "Count"]] + [[k, n] for k, n in v["components"].items()], [90, 40])
            table([["Relationship", "Basis", "Count"]] + [[r["type"], r["basis"], r["count"]] for r in v["relationships"]], [70, 70, 30])
        elif key == "technology_stack":
            table([["Ecosystem", "Packages"]] + [[k, n] for k, n in v["dependencies_by_ecosystem"].items()], [60, 40])
            table([["Dockerfile", "Final user", "Base images"]] + [[d["file"], d["final_user"], ", ".join(d["base_images"] or [])] for d in v["dockerfiles"]], [60, 40, 80])
        elif key == "frontend_inventory":
            table([["Module", "Route", "Status", "API clients"]] + [[m["name"], m["route"], m["status"], ", ".join(m["api_clients"] or [])] for m in v], [40, 35, 45, 60], 60)
        elif key == "backend_inventory":
            table([["Router", "Endpoints", "No in-code auth", "Permissions"]] + [[r["name"], r["endpoint_count"], r["unauthenticated_endpoints"], ", ".join(r["permissions"] or [])[:80]] for r in v["routers"]], [40, 22, 28, 90], 80)
            table([["Middleware", "File"]] + [[m["name"], m["file"]] for m in v["middleware"]], [60, 120])
            table([["Worker class", "File"]] + [[m["name"], m["file"]] for m in v["worker_classes"]], [60, 120])
        elif key == "api_inventory":
            story.append(P(f"{v['total']} endpoints; {v['with_in_code_auth']} with in-code auth, {v['without_in_code_auth']} without (inferred)."))
            table([["Method", "Path", "Auth", "Permission"]] + [[a["method"], a["path"], "yes" if a["auth_required"] else "NO", a["permission"] or ""] for a in v["endpoints"] if not a["auth_required"]], [18, 100, 15, 45], 40)
            story.append(P("Table above lists endpoints WITHOUT in-code auth; the full inventory is in the JSON/CSV export.", small))
        elif key == "database_architecture":
            for inv in v["inventory"]:
                story.append(P({k: inv[k] for k in ("table_count", "migration_count", "alembic_heads", "tables_runtime_ddl_only", "foreign_keys", "unindexed_foreign_keys") if k in inv}))
            table([["Table", "Defined in", "Alembic", "Cols", "PK"]] + [[t["name"], t["defined_in"], "yes" if t["in_alembic"] else "runtime only", t["columns"], ", ".join(t["primary_key"] or [])] for t in v["tables"]], [40, 70, 22, 12, 30], 70)
        elif key == "security_engine_inventory":
            table([["Engine", "Category", "LOC", "Tests", "Status"]] + [[e["name"], e["category"], e["lines_of_code"], e["test_files"], e["status"]] for e in v["engines"]], [45, 45, 20, 15, 50], 60)
        elif key in ("attack_graph_assessment", "purple_team_assessment"):
            if "features" in v:
                story.append(P(v.get("summary", "")))
                table([["Capability", "Status", "Relationship class", "Review"]] + [[f["name"], f["status"], f.get("relationship_class") or "", "STALE" if f.get("stale") else "current"] for f in v["features"]], [55, 45, 45, 25], 40)
                table([["Gap", "Priority", "Recommendation"]] + [[g["title"], g["priority"], g["recommendation"]] for g in v.get("gaps", [])], [45, 18, 117])
            else:
                story.append(P(v["note"]))
        elif key == "authentication_assessment":
            c = v["controls"]
            if "features" in c:
                table([["Control", "Status", "Notes"]] + [[f["name"], f["status"], f.get("notes", "")] for f in c["features"]], [38, 38, 104], 40)
            table([["Severity", "Finding", "Verification"]] + [[f["severity"], f["title"], f["verification"]] for f in v["findings"]], [22, 120, 38])
        elif key == "test_coverage":
            story.append(P(f"{v['test_files']} test files, {v['tests_discovered']} test cases, {v['tests_statically_skipped']} statically skipped. Passing/failing: unknown (not executed)."))
            story.append(P("Engines without tests/<engine>/: " + (", ".join(v["engines_without_tests"]) or "none")))
        elif key in ("technical_debt", "security_findings"):
            table([["Severity", "Title", "Verification", "Status"]] + [[f["severity"], f["title"], f["verification_status"], f["status"]] for f in v], [20, 110, 30, 20], 60)
        elif key == "missing_capabilities":
            table([["Area", "Capability", "Status"]] + [[m["area"], m["capability"], m["status"]] for m in v], [55, 85, 40], 70)
        elif key == "recommendations":
            table([["Severity", "Recommended action", "For"]] + [[r["severity"], r["action"], r["finding"]] for r in v], [18, 100, 62], 40)
        elif key == "verification_evidence":
            story.append(P(f"{v['evidence_records']} evidence records. By verification status: {v['by_verification_status']}"))
            table([["Stage", "Status", "ms", "Retries", "Items"]] + [[s_["name"], s_["status"], s_["duration_ms"], s_["retry_count"], s_["item_count"]] for s_ in v["stages"]], [60, 30, 20, 20, 20])
        elif key == "limitations":
            for line in v:
                story.append(P("- " + line, small))
        if key in ("api_inventory", "database_architecture"):
            story.append(PageBreak())
    doc.build(story)
    return buf.getvalue()
