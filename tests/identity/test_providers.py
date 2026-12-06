"""Active Directory, Entra ID, Azure RBAC and GCP IAM: collectors, evaluators, paths and findings on provider-shaped documents."""
import pytest

from siorf.identity.analysis import GraphView, privilege_findings, simulate
from siorf.identity.collectors import ad, azure, entra, gcp
from siorf.identity.collectors.ad import parse_sddl
from siorf.identity.engine import ALLOWED, CONDITIONAL, DENIED, UNKNOWN, IdentityModel, PermissionEngine
from siorf.identity.model import CollectorError
from tests.identity import fixtures_ext as fx

DS = fx.DSID


def adk(name):
    return {"alice": f"ad:corp.local:{DS}-1103", "bob": f"ad:corp.local:{DS}-1107", "carol": f"ad:corp.local:{DS}-1109", "da": f"ad:corp.local:{DS}-512", "helpdesk": f"ad:corp.local:{DS}-1105",
            "itadm": f"ad:corp.local:{DS}-1104", "backup": f"ad:corp.local:{DS}-1108", "sql": f"ad:corp.local:{DS}-1110", "web01": f"ad:corp.local:{DS}-1201"}[name]


@pytest.fixture(scope="module")
def adm():
    return IdentityModel.from_bundles([ad.collect(fx.ad_doc(), 1.0)])


# ------------------------------------------------------------------------------------------------ Active Directory
def test_sddl_parser_handles_aliases_hex_masks_object_guids_and_inherit_only():
    owner, aces = parse_sddl(f"O:DAG:BAD:AI(A;;GA;;;BA)(D;;WP;;;AU)(OA;;CR;{ad.GUID_FORCE_CHANGE_PW};;{DS}-1105)(A;IO;GA;;;WD)(A;;0x000f01ff;;;SY)", DS)
    assert owner == f"{DS}-512"
    assert [(a["type"], a["trustee"]) for a in aces] == [("allow", "S-1-5-32-544"), ("deny", "S-1-5-11"), ("allow", f"{DS}-1105"), ("allow", "S-1-5-18")]
    assert aces[0]["rights"] == ["GenericAll"] and aces[1]["rights"] == ["WriteProperty"] and aces[2]["rights"] == ["ControlAccess"]
    assert "GenericAll" in aces[3]["rights"] and {"WriteDacl", "WriteOwner"} <= set(aces[3]["rights"])         # 0xF01FF = AD "Full control"
    assert aces[2]["object_type"] == ad.GUID_FORCE_CHANGE_PW                              # inherit-only ACE was skipped


def test_ad_collector_nesting_trust_delegation_and_no_secrets(adm):
    assert any(e.type == "MEMBER_OF" and e.src == adk("bob") and e.dst == adk("itadm") for e in adm.edges)
    assert any(e.type == "MEMBER_OF" and e.src == adk("itadm") and e.dst == adk("da") for e in adm.edges)
    t = [e for e in adm.edges if e.type == "TRUSTS" and e.src == "ad:corp.local"][0]
    assert "SID filtering" in t.conditions[0] and t.evidence.locator.endswith("trustAttributes")
    assert any(e.type == "DELEGATES_TO" and e.detail["protocol_transition"] for e in adm.edges)
    assert adm.nodes[adk("da")].attrs["privileged_group"] == "Domain Admins"
    assert "unicodePwd" not in str([n.attrs for n in adm.nodes.values()])
    assert all(e.evidence and e.evidence.source == "ldap:active-directory" for e in adm.edges if e.type in ("MEMBER_OF", "CAN_MODIFY", "CAN_IMPERSONATE"))
    with pytest.raises(CollectorError):
        ad.collect({"domain": "x"})


def test_ad_nested_group_exposure_and_acl_paths_are_classified(adm):
    v = GraphView(adm)
    bob = [p for p in v.paths_from(adk("bob")) if p["target"] == adk("da")][0]
    assert bob["hops"] == 2 and bob["classification"] == "VERIFIED_CONFIGURATION_PATH" and [s["edge_type"] for s in bob["steps"]] == ["MEMBER_OF", "MEMBER_OF"]
    carol = [p for p in v.paths_from(adk("carol")) if p["target"] == adk("da")][0]
    assert carol["classification"] == "INFERRED_PATH" and carol["steps"][-1]["edge_type"] == "CAN_MODIFY" and "AddMember" in carol["steps"][-1]["mechanism"]
    assert "ACL grants" in carol["steps"][-1]["mechanism"] and carol["steps"][-1]["evidence"]["locator"].endswith("nTSecurityDescriptor.DACL")
    assert any(c["capability"] == "ad.dcsync" for c in v.caps[adk("backup")])                       # svc-backup HOLDS the replication rights itself: a privileged identity, not a path


def test_ad_evaluator_membership_acl_and_unknowns(adm):
    e = PermissionEngine(adm)
    assert e.evaluate(adk("bob"), "memberOf", adk("da")).result == ALLOWED
    assert e.evaluate(adk("sql"), "memberOf", adk("da")).result == DENIED
    assert e.evaluate(adk("carol"), "AddMember", adk("da")).result == ALLOWED                             # via the Helpdesk group's GenericAll
    assert e.evaluate(adk("sql"), "AddMember", adk("da")).result == DENIED
    assert e.evaluate(adk("carol"), "ForceChangePassword", adk("alice")).result == ALLOWED
    assert e.evaluate(adk("backup"), "DCSync", "ad:corp.local").result == ALLOWED
    assert e.evaluate(adk("alice"), "DCSync", "ad:corp.local").result == DENIED
    assert e.evaluate(adk("carol"), "WriteDacl", adk("bob")).result == UNKNOWN                            # bob's descriptor was not collected


def test_ad_findings_cover_kerberos_delegation_acl_trust_and_admincount(adm):
    f = {x["rule_id"] for x in privilege_findings(GraphView(adm))}
    assert {"kerberoastable_config", "asrep_roastable_config", "unconstrained_delegation", "constrained_delegation_protocol_transition", "dangerous_acl_on_privileged_object", "cross_domain_trust_risk",
            "stale_admincount", "privileged_identity", "shadow_admin"} <= f
    sql = next(x for x in privilege_findings(GraphView(adm)) if x["rule_id"] == "kerberoastable_config")
    assert sql["severity"] == "medium" and "offline" in sql["explanation"]
    acl = next(x for x in privilege_findings(GraphView(adm)) if x["rule_id"] == "dangerous_acl_on_privileged_object" and "Domain Admins" in x["title"])
    assert acl["severity"] == "critical" and acl["principal"] == adk("helpdesk")


def test_ad_whatif_removing_the_acl_edge_cuts_carols_path(adm):
    one = simulate(adm, [{"op": "remove_edge", "type": "CAN_MODIFY", "src": adk("helpdesk"), "dst": adk("da")}])
    # removing only the AddMember right does NOT cut carol's access: Helpdesk can also reset alice's password and alice is a Domain Admin. The simulator must say so.
    assert not any(p["start"] == adk("carol") and p["target"] == adk("da") for p in one["eliminated"]) and any(p["start"] == adk("carol") and p["target"] == adk("da") for p in one["remaining"])
    r = simulate(adm, [{"op": "remove_edge", "type": "CAN_MODIFY", "src": adk("helpdesk"), "dst": adk("da")}, {"op": "remove_edge", "type": "CAN_IMPERSONATE", "src": adk("helpdesk"), "dst": adk("alice")}])
    assert any(p["start"] == adk("carol") and p["target"] == adk("da") for p in r["eliminated"]) and not any(p["start"] == adk("carol") and p["target"] == adk("da") for p in r["remaining"])
    r2 = simulate(adm, [{"op": "remove_membership", "member": adk("itadm"), "group": adk("da")}])
    assert any(p["start"] == adk("bob") for p in r2["eliminated"])


# ------------------------------------------------------------------------------------------------ Entra ID
@pytest.fixture(scope="module")
def enm():
    return IdentityModel.from_bundles([entra.collect(fx.entra_doc(), 1.0)])


def test_entra_paths_findings_and_evaluator(enm):
    v = GraphView(enm)
    k = lambda i: f"entra:{i}"
    appadm = [p for p in v.paths_from(k("u-appadm")) if p["target"] == k("sp-app")][0]
    assert appadm["classification"] == "INFERRED_PATH" and [s["edge_type"] for s in appadm["steps"]] == ["ASSIGNED_ROLE", "CAN_IMPERSONATE"] and "add a client secret" in appadm["steps"][1]["mechanism"]
    dev = [p for p in v.paths_from(k("u-dev")) if p["target"] == k("sp-app")][0]
    assert dev["hops"] == 1 and "owner" in dev["steps"][0]["mechanism"]
    assert any(c["capability"] == "entra.graph_privileged" for c in v.caps[k("sp-app")]) and any(c["capability"] == "entra.graph_high" for c in v.caps[k("sp-low")])
    f = {x["rule_id"] for x in privilege_findings(v)}
    assert {"external_identity_privileged", "stale_privileged_identity", "risky_consent_grant", "privileged_identity", "shadow_admin"} <= f
    assert "stale_privileged_identity" in f and not any(x["rule_id"] == "stale_privileged_identity" and x["principal"] == k("u-admin") for x in privilege_findings(v))
    e = PermissionEngine(enm)
    assert e.evaluate(k("u-admin"), "role", "Global Administrator").result == ALLOWED
    assert e.evaluate(k("u-dev"), "role", "Global Administrator").result == DENIED and e.evaluate(k("u-dev"), "role", "Global Administrator").unresolved_context
    assert e.evaluate(k("sp-app"), "graph-permission", "RoleManagement.ReadWrite.Directory").result == ALLOWED
    assert e.evaluate(k("sp-low"), "graph-permission", "RoleManagement.ReadWrite.Directory").result == DENIED


def test_entra_reports_missing_datasets_instead_of_assuming_safe():
    b = entra.collect({"users": [{"id": "u", "displayName": "U"}]}, 1.0)
    assert any("'directoryRoles' was not provided" in w for w in b.warnings) and any("absence is not safety" in w for w in b.warnings)
    with pytest.raises(CollectorError):
        entra.collect({"nothing": 1})


# ------------------------------------------------------------------------------------------------ Azure RBAC
@pytest.fixture(scope="module")
def azm():
    return IdentityModel.from_bundles([azure.collect(fx.azure_doc(), 1.0)])


def test_azure_capabilities_scope_inheritance_deny_conditions_and_planes(azm):
    P = lambda i: f"azure:principal:{i}"
    v = GraphView(azm)
    assert any(c["capability"] == "azure.owner" and c["severity"] == "critical" for c in v.caps[P("p-alice")])
    assert [c["capability"] for c in v.caps[P("p-bob")]] == ["azure.contributor"] and v.caps[P("p-bob")][0]["severity"] == "medium"            # contributor at a resource group
    assert P("p-erin") not in v.caps                                                                                                              # conditional Owner is not an unconditional capability
    e = PermissionEngine(azm)
    vm = f"{fx.RG}/providers/Microsoft.Compute/virtualMachines/web1"
    assert e.evaluate(P("p-bob"), "Microsoft.Compute/virtualMachines/delete", vm).result == DENIED                                                # deny assignment overrides Contributor
    assert e.evaluate(P("p-alice"), "Microsoft.Compute/virtualMachines/delete", vm).result == ALLOWED                                             # alice is excluded from the deny assignment
    assert e.evaluate(P("p-carol"), "Microsoft.Compute/virtualMachines/read", vm).result == ALLOWED                                               # group Reader at the subscription, inherited down
    assert e.evaluate(P("p-carol"), "Microsoft.Compute/virtualMachines/write", vm).result == DENIED
    blob = f"{fx.RG}/providers/Microsoft.Storage/storageAccounts/sa1"
    act = "Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read"
    assert e.evaluate(P("p-mi"), act, blob, {"plane": "data"}).result == ALLOWED and e.evaluate(P("p-mi"), act, blob).result == DENIED          # data plane != management plane
    assert e.evaluate(P("p-carol"), act, blob, {"plane": "data"}).result == DENIED                                                                # Reader has no data actions
    c = e.evaluate(P("p-erin"), "Microsoft.Compute/virtualMachines/read", vm)
    assert c.result == CONDITIONAL and "ABAC" in c.conditions[0]
    assert e.evaluate(P("p-bob"), "Microsoft.Compute/virtualMachines/read", "/subscriptions/other/resourceGroups/x").result == DENIED           # a different subscription is outside the scope


def test_azure_findings_and_collector_warnings(azm):
    f = privilege_findings(GraphView(azm))
    rules = {x["rule_id"] for x in f}
    assert {"custom_role_wildcard", "managed_identity_privileged", "privileged_identity"} <= rules
    assert any(x["rule_id"] == "managed_identity_privileged" and x["principal"] == "azure:principal:p-ci" for x in f)
    doc = fx.azure_doc()
    doc["roleAssignments"].append({"id": "x", "principalId": "p-bob", "principalType": "User", "roleDefinitionId": fx.RD("ghost"), "scope": fx.SUB})
    b = azure.collect(doc, 1.0)
    assert any("UNKNOWN" in w for w in b.warnings)
    assert PermissionEngine(IdentityModel.from_bundles([b])).evaluate("azure:principal:p-bob", "Microsoft.Foo/bar/read", fx.SUB).result == UNKNOWN


# ------------------------------------------------------------------------------------------------ GCP IAM
@pytest.fixture(scope="module")
def gcm():
    return IdentityModel.from_bundles([gcp.collect(fx.gcp_doc(), 1.0)])


def test_gcp_hierarchy_impersonation_path_conditions_and_unknown_roles(gcm):
    U = lambda i: f"gcp:user:{i}"
    SA = "gcp:serviceAccount:sa-deploy@p1.iam.gserviceaccount.com"
    v = GraphView(gcm)
    p = [x for x in v.paths_from(U("dev@x.com")) if x["target"] == SA][0]
    assert p["classification"] == "VERIFIED_CONFIGURATION_PATH" and p["steps"][0]["edge_type"] == "CAN_IMPERSONATE" and "mint tokens" in p["steps"][0]["mechanism"]
    assert any(c["capability"] == "gcp.owner" for c in v.caps[SA]) and any(c["capability"] == "gcp.owner" and c["scope"] == "organizations/1" for c in v.caps[U("admin@x.com")])
    assert U("contractor@x.com") not in v.caps                                                                       # conditional owner is not an unconditional capability
    e = PermissionEngine(gcm)
    assert e.evaluate(U("admin@x.com"), "compute.instances.delete", "projects/p1").result == ALLOWED                 # org-level Owner inherited to the project
    assert e.evaluate(U("dev@x.com"), "compute.instances.list", "projects/p1").result == UNKNOWN                    # TokenCreator's permissions are not in the export: UNKNOWN, not DENIED
    assert e.evaluate(U("dev@x.com"), "compute.instances.list", "projects/p2").result == ALLOWED                     # allAuthenticatedUsers Viewer on p2 (public-ish)
    c = e.evaluate(U("contractor@x.com"), "compute.instances.delete", "projects/p2")
    assert c.result in (CONDITIONAL,) and "binding condition" in c.conditions[0]
    ci = e.evaluate("gcp:serviceAccount:ci@p2.iam.gserviceaccount.com", "compute.instances.create", "projects/p2")
    assert ci.result == ALLOWED and e.evaluate("gcp:serviceAccount:ci@p2.iam.gserviceaccount.com", "compute.instances.create", "projects/p1").result == DENIED


def test_gcp_cel_conditions_are_evaluated_against_the_supplied_context(gcm):
    from siorf.identity.conditions import eval_cel
    e = PermissionEngine(gcm)
    c = "gcp:user:contractor@x.com"
    act = "compute.instances.delete"
    assert e.evaluate(c, act, "projects/p2").result == CONDITIONAL                                              # no context: undecided
    ok = e.evaluate(c, act, "projects/p2", {"request.time": "2026-06-01T00:00:00Z"})
    assert ok.result == ALLOWED and "condition holds" in " ".join(ok.trace)
    late = e.evaluate(c, act, "projects/p2", {"request.time": "2031-01-01T00:00:00Z"})
    assert late.result == DENIED and "condition is false" in " ".join(late.trace)                                # the temporary grant expired
    assert eval_cel("resource.name.startsWith('projects/p1/') && request.time < timestamp('2030-01-01T00:00:00Z')", {"resource.name": "projects/p1/zones/x", "request.time": "2026-01-01T00:00:00Z"})[0] is True
    assert eval_cel("resource.name.startsWith('projects/p1/')", {"resource.name": "projects/p2/x"})[0] is False
    assert eval_cel("resource.type == 'compute.googleapis.com/Instance'", {})[0] is None                       # key not supplied
    assert eval_cel("a == b || c == d", {})[0] is None and eval_cel("api.getAttribute('x', 1) == 2", {})[0] is None   # unsupported constructs stay undecided
    assert eval_cel(None, {}) == (True, [])


def test_gcp_findings_and_federation(gcm):
    f = privilege_findings(GraphView(gcm))
    rules = {x["rule_id"] for x in f}
    assert {"public_binding", "basic_role_binding", "privileged_identity", "shadow_admin"} <= rules
    assert any(x["rule_id"] == "public_binding" and x["severity"] == "critical" and x["evidence"] for x in f)
    assert any(e.type == "TRUSTS" and "githubusercontent" in e.dst for e in gcm.edges)
    with pytest.raises(CollectorError):
        gcp.collect({"x": 1})
