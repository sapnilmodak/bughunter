"""Purple team reports. Every number comes from the stored records at generation time; sections without data say so. The report body and its sha256 are stored, so a report never changes afterwards."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import time
import uuid
from html import escape
from typing import Any, Dict, List, Optional

from siorf.campaigns.governance import Actor, _err
from siorf.platform_audit.reporting import _csv_safe
from siorf.purpleops.base import PXBase
from siorf.purpleops.coverage import METHODOLOGY
from siorf.purpleops.metrics import PMET

KINDS = ("executive", "technical", "coverage", "detection_engineering", "control_effectiveness", "gaps", "remediation")
LIMITATIONS = [
    "The platform executes no attack: results describe what authorized people performed or recorded, and what configured telemetry showed.",
    "Absence of an event is counted only when the source was shown to be working; otherwise the result is inconclusive.",
    "Response times come from analyst-recorded timestamps.",
    "Coverage and success rates describe the tested scenarios only. They are not a probability that the organization is secure.",
]
VAL_COLS = ["validation_id", "scenario_key", "scenario_version", "asset_id", "execution_status", "telemetry_status", "detection_status", "prevention_status", "response_status", "detection_latency_s", "evidence_artifact_id", "ended_at"]
GAP_COLS = ["gap_id", "category", "technique_id", "severity", "status", "confidence", "owner", "occurrences", "regression", "observed", "recommendation"]


class ReportService(PXBase):
    def __init__(self, db: Any, platform: Any, **kw: Any):
        super().__init__(db, **kw)
        self.p = platform

    async def build(self, ws: str, actor: Actor, kind: str, title: str, campaign_id: Optional[str] = None, since: Optional[float] = None, until: Optional[float] = None, domain: str = "enterprise-attack") -> Dict[str, Any]:
        await self.ensure_schema()
        if kind not in KINDS:
            raise _err(f"kind must be one of {list(KINDS)}", 422)
        t0 = time.perf_counter()
        campaign = await self.p.validations.campaign(ws, campaign_id) if campaign_id else None
        f = {"campaign_id": campaign_id, "since": since, "until": until}
        rows = await self.p.coverage._validations(ws, f)
        vals = [{**{k: r.get(k) for k in VAL_COLS if k != "detection_latency_s"}, "detection_latency_s": ((self.jl(r["result"], {}) or {}).get("latency", {}).get("detection", {}) or {}).get("seconds")} for r in rows]
        gaps = (await self.p.gaps.list(ws, {"campaign_id": campaign_id}, 500))["items"]
        data: Dict[str, Any] = {
            "title": title, "kind": kind, "workspace_id": ws,
            "objectives": campaign["purple_profile"]["config"]["objective"] if campaign and campaign["purple_profile"] else (campaign["campaign"]["objectives"] if campaign else None),
            "scope": {"campaign": campaign["campaign"]["name"], "status": campaign["campaign"]["status"], "items": campaign["campaign"].get("scope")} if campaign else {"workspace": "all campaigns"},
            "period": {"since": since, "until": until},
            "methodology": {"correlation": "correlation/1: identifier, or expected fields + asset + user/source address; a time window alone never counts", "effectiveness": METHODOLOGY},
            "limitations": LIMITATIONS,
        }
        eff = await self.p.coverage.effectiveness(ws, None, f)
        data["outcomes"] = {k: eff[k] for k in ("validations_completed", "validations_counted", "detection", "prevention", "response", "telemetry", "evidence_completeness", "latency", "composite")}
        data["gap_summary"] = {"total": len(gaps), "by_status": _count(gaps, "status"), "by_category": _count(gaps, "category")}
        controls = (await self.p.controls.list(ws, None, True, 500))["items"]
        data["controls"] = [{k: c[k] for k in ("control_id", "name", "category", "vendor", "product", "product_version", "integration_status", "health_status")} for c in controls]
        if kind in ("executive", "technical", "coverage"):
            try:
                m = await self.p.coverage.matrix(ws, domain, f)
                data["attack"] = {"domain": domain, "dataset_version": m["dataset_version"], "counts": m["counts"], "summary": m["summary"]}
                data["techniques"] = [{"technique_id": c["technique_id"], "name": c["name"], "status": c["status"], **{k: c["dimensions"][k] for k in ("validations", "validated_rules", "age_days")}} for c in m["techniques"] if c["status"] != "NOT_ASSESSED"]
            except Exception as exc:
                data["attack"] = {"unavailable": str(exc)[:300]}
        if kind in ("technical", "executive", "remediation", "control_effectiveness"):
            data["validations"] = vals if kind != "executive" else vals[:20]
        if kind in ("technical", "executive", "gaps", "remediation"):
            data["gaps"] = [{k: g.get(k) for k in GAP_COLS} for g in gaps]
        if kind == "remediation":
            data["retests"] = []
            for g in gaps[:200]:
                full = await self.p.gaps.get(ws, g["gap_id"])
                if full["retests"]:
                    data["retests"].append({"gap_id": g["gap_id"], "status": g["status"], "before": full["before"], "after": full["retests"][-1]})
        if kind == "control_effectiveness":
            data["per_control"] = []
            for c in controls[:100]:
                e = await self.p.coverage.effectiveness(ws, c["control_id"], f)
                data["per_control"].append({"control_id": c["control_id"], "name": c["name"], **{k: e[k] for k in ("validations_counted", "detection", "prevention", "response", "telemetry", "composite")}})
        if kind == "detection_engineering":
            rules = (await self.p.rules.list(ws, limit=500))["items"]
            data["rules"] = [{k: r[k] for k in ("rule_id", "name", "format", "current_version", "lifecycle", "validation_status", "review_status", "deployment_status", "last_test_passed", "techniques")} for r in rules]
        data["evidence_references"] = [{"validation_id": v["validation_id"], "artifact_id": v["evidence_artifact_id"]} for v in vals if v["evidence_artifact_id"]]
        data["history"] = (await self.p.coverage.trends(ws, domain, 20))["items"]
        body = self.js(data)
        rid = str(uuid.uuid4())
        await self.db.execute("INSERT INTO px_reports (report_id,workspace_id,kind,title,campaign_id,body,body_sha256,created_by,created_at) VALUES (?,?,?,?,?,?,?,?,?)",
                              (rid, ws, kind, title[:200], campaign_id, body, hashlib.sha256(body.encode()).hexdigest(), actor.user_id, self._now()))
        PMET.observe("reports", time.perf_counter() - t0, kind)
        return await self.get(ws, rid)

    async def get(self, ws: str, report_id: str) -> Dict[str, Any]:
        await self.ensure_schema()
        r = await self.db.fetchone("SELECT * FROM px_reports WHERE workspace_id=? AND report_id=?", (ws, report_id))
        if not r:
            raise _err("report not found", 404)
        return {**{k: r[k] for k in ("report_id", "kind", "title", "campaign_id", "body_sha256", "created_by", "created_at")}, "integrity_ok": hashlib.sha256(r["body"].encode()).hexdigest() == r["body_sha256"], "data": self.jl(r["body"], {})}

    async def list(self, ws: str, limit: int = 100, offset: int = 0) -> Dict[str, Any]:
        await self.ensure_schema()
        limit, offset = self.page(limit, offset)
        total = (await self.db.fetchone("SELECT COUNT(*) AS n FROM px_reports WHERE workspace_id=?", (ws,)))["n"]
        rows = await self.db.fetchall(f"SELECT report_id, kind, title, campaign_id, body_sha256, created_by, created_at FROM px_reports WHERE workspace_id=? ORDER BY created_at DESC LIMIT {limit} OFFSET {offset}", (ws,))
        return {"items": rows, "total": total, "limit": limit, "offset": offset}

    async def export(self, ws: str, report_id: str, fmt: str) -> tuple:
        r = await self.get(ws, report_id)
        if not r["integrity_ok"]:
            raise _err("the stored report does not match its recorded hash", 409)
        if fmt == "json":
            return json.dumps(r, indent=2, sort_keys=True, default=str).encode(), "application/json"
        if fmt == "csv":
            return render_csv(r).encode("utf-8"), "text/csv"
        if fmt == "pdf":
            return render_pdf(r), "application/pdf"
        raise _err("format must be json, csv or pdf", 422)


def _count(rows: List[Dict[str, Any]], key: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for r in rows:
        out[r[key]] = out.get(r[key], 0) + 1
    return out


def _tables(data: Dict[str, Any]) -> List[tuple]:
    return [(k, v) for k, v in data.items() if isinstance(v, list) and v and isinstance(v[0], dict)]


def render_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["report", _csv_safe(report["title"]), report["kind"], report["body_sha256"]])
    for name, rows in _tables(report["data"]):
        cols = list(dict.fromkeys(k for r in rows for k in r))
        w.writerow([])
        w.writerow([f"[{name}]"])
        w.writerow(cols)
        for r in rows:
            w.writerow([_csv_safe(json.dumps(r.get(c), default=str) if isinstance(r.get(c), (dict, list)) else r.get(c)) for c in cols])
    return buf.getvalue()


def render_pdf(report: Dict[str, Any]) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4, landscape
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    ss = getSampleStyleSheet()
    body = ParagraphStyle("b", parent=ss["BodyText"], fontSize=7.5, leading=10)

    def p(t: Any, st=body):
        text = "not available" if t is None else json.dumps(t, default=str) if isinstance(t, (dict, list)) else str(t)
        return Paragraph(escape(text[:900]), st)
    story: List[Any] = [Paragraph(escape(report["title"]), ss["Title"]), p(f"{report['kind']} report | generated {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(report['created_at']))} | sha256 {report['body_sha256']}")]
    for key, value in report["data"].items():
        if key in ("title", "kind"):
            continue
        story.append(Paragraph(escape(key.replace("_", " ").title()), ss["Heading2"]))
        if isinstance(value, list) and value and isinstance(value[0], dict):
            every = list(dict.fromkeys(k for r in value for k in r))
            cols = every[:9]
            if len(every) > len(cols):                       # never drop fields silently
                story.append(p(f"Columns not shown here (see the JSON and CSV exports): {', '.join(every[len(cols):])}"))
            rows = [[p(c) for c in cols]] + [[p(r.get(c)) for c in cols] for r in value[:300]]
            t = Table(rows, colWidths=[261 * mm / len(cols)] * len(cols), repeatRows=1)
            t.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dfe9f3")), ("GRID", (0, 0), (-1, -1), 0.25, colors.grey), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
            story.append(t)
            if len(value) > 300:
                story.append(p(f"{len(value) - 300} further rows are in the JSON and CSV exports."))
        elif isinstance(value, list):
            story += [p(f"- {x}") for x in value] or [p("none")]
        elif isinstance(value, dict):
            story += [p(f"{k}: {json.dumps(v, default=str)}") for k, v in value.items()] or [p("none")]
        else:
            story.append(p(value))
    story.append(Spacer(1, 6))
    buf = io.BytesIO()
    SimpleDocTemplate(buf, pagesize=landscape(A4), leftMargin=18 * mm, rightMargin=18 * mm, topMargin=14 * mm, bottomMargin=14 * mm, title=report["title"]).build(story)
    return buf.getvalue()
