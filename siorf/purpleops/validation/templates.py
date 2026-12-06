"""Starter definitions for the thirteen scenario categories. They are drafts to be completed: every REPLACE_ value must be replaced, and approval is refused while one remains.
All describe observation or a harmless action an authorized person performs with their own test account or system."""
from __future__ import annotations

from typing import Any, Dict, List

PLACEHOLDER = "REPLACE_"


def _t(category: str, name: str, objective: str, method: str, instructions: str, events: List[Dict[str, Any]], detections: bool = False, prevention: Dict[str, Any] = None, response: bool = False,
       controls: List[str] = None, techniques: List[str] = None) -> Dict[str, Any]:
    expected: Dict[str, Any] = {"events": events}
    if detections:
        expected["detections"] = [{"id": "rule_alert", "external_rule_id": "REPLACE_WITH_RULE_ID"}]
        expected["max_detection_latency_s"] = 300
    if prevention:
        expected["prevention"] = prevention
    if response:
        expected["response"] = {"actions": ["acknowledged"], "max_minutes": 60}
    return {"category": category, "name": name, "objective": objective,
            "definition": {"attack_techniques": techniques or [], "required_control_categories": controls or ["siem"], "method": {"kind": method, "instructions": instructions}, "expected": expected,
                           "timeout_s": 900, "cleanup": ["Remove or disable anything created for this check."], "evidence_requirements": ["source events with hashes"], "non_destructive": True}}


def _ev(i: str, category: str, **match: str) -> Dict[str, Any]:
    return {"id": i, "category": category, "match": match}


TEMPLATES: List[Dict[str, Any]] = [
    _t("authentication_telemetry", "Failed sign-in is logged", "A failed sign-in of the test account reaches the SIEM and alerts.", "manual_action", "Enter one wrong password for the test account on the named host.",
       [_ev("logon", "authentication", outcome="failure", user_name="REPLACE_TEST_ACCOUNT")], detections=True, techniques=["T1110"]),
    _t("account_lifecycle", "Account creation is audited", "Creating and removing a test account produces audit events.", "manual_action", "Create a disabled test account through the normal process, then delete it.",
       [_ev("change", "identity", event_type="REPLACE_ACCOUNT_CREATED_EVENT")], techniques=["T1136"], controls=["identity"]),
    _t("identity_policy", "Access policy denies the test identity", "A test identity without a role is refused.", "manual_action", "Sign in with the unprivileged test identity and open the restricted application.",
       [_ev("decision", "authentication", user_name="REPLACE_TEST_ACCOUNT")], prevention={"category": "authentication", "match": {"user_name": "REPLACE_TEST_ACCOUNT"}}, controls=["identity"]),
    _t("endpoint_telemetry", "Process creation is recorded", "A harmless command on the test host is recorded by the endpoint sensor.", "manual_action", "Run a benign, agreed command (for example the system version command) on the test host.",
       [_ev("process", "process", host="REPLACE_TEST_HOST")], controls=["edr"]),
    _t("network_monitoring", "Network flow is observed", "A connection from the test host to an approved test service is recorded.", "manual_action", "Connect once from the test host to the approved internal test service.",
       [_ev("flow", "network", src_ip="REPLACE_TEST_HOST_IP")], controls=["ndr"]),
    _t("dns_monitoring", "DNS query is logged", "A lookup of an agreed test name is logged.", "manual_action", "Resolve the agreed test domain from the test host.",
       [_ev("query", "dns", **{"raw.dns.question.name": "REPLACE_TEST_DOMAIN"})], controls=["siem"], techniques=["T1071.004"]),
    _t("firewall_policy", "Firewall blocks a disallowed connection", "A connection to a destination the policy forbids is blocked and logged.", "manual_action", "From the test host, attempt one connection to the agreed blocked test address.",
       [_ev("fw", "firewall", dst_ip="REPLACE_BLOCKED_TEST_IP")], prevention={"category": "firewall", "match": {"dst_ip": "REPLACE_BLOCKED_TEST_IP"}}, controls=["firewall"]),
    _t("cloud_audit_logging", "Cloud change is audited", "A reversible change in the test account appears in the audit log.", "manual_action", "Add and remove a tag on a test resource.",
       [_ev("audit", "cloud_audit", event_type="REPLACE_API_ACTION")], controls=["cloud"]),
    _t("application_logging", "Application security event is logged", "A rejected request to the test application is logged.", "manual_action", "Request a page the test user may not access.",
       [_ev("app", "application", outcome="failure", host="REPLACE_APP_HOST")], controls=["siem"]),
    _t("alert_routing", "Alert reaches its destination", "A test alert is delivered to the on-call destination and acknowledged.", "manual_action", "Trigger the product's built-in test alert.",
       [_ev("alert", "endpoint_alert", rule_ref="REPLACE_TEST_RULE_ID")], detections=True, response=True),
    _t("detection_rule_matching", "Rule fires on recorded data", "The deployed rule matches telemetry captured in the lab.", "recorded_telemetry", "Select the capture window recorded in the controlled lab.",
       [_ev("source", "application", host="REPLACE_LAB_HOST")], detections=True),
    _t("incident_response", "Response workflow is followed", "An agreed exercise alert is acknowledged and handled in time.", "manual_action", "Raise the exercise alert and let the on-call process run.",
       [_ev("alert", "endpoint_alert", rule_ref="REPLACE_EXERCISE_RULE_ID")], response=True),
    _t("control_health", "Control keeps sending telemetry", "Normal operation produces events from the control.", "passive_observation", "No action: normal events are expected within the window.",
       [_ev("any", "authentication", host="REPLACE_MONITORED_HOST")]),
]
