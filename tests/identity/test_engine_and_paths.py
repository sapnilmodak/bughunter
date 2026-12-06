"""Collectors -> permission engine -> derived edges -> attack paths -> blast radius -> what-if, on provider-shaped documents."""
import pytest

from siorf.identity.analysis import GraphView, apply_changes, privilege_findings, simulate
from siorf.identity.collectors import aws, kubernetes, linux
from siorf.identity.engine import ALLOWED, CONDITIONAL, DENIED, UNKNOWN, IdentityModel, PermissionEngine
from siorf.identity.model import CollectorError, match_glob
from tests.identity.fixtures import A, EXT, LINUX, arn, aws_doc, k8s_doc


@pytest.fixture(scope="module")
def awsm():
    return IdentityModel.from_bundles([aws.collect(aws_doc(), 1.0)])


@pytest.fixture(scope="module")
def k8sm():
    return IdentityModel.from_bundles([kubernetes.collect(k8s_doc(), "prod", 1.0)])


@pytest.fixture(scope="module")
def linm():
    return IdentityModel.from_bundles([linux.collect(LINUX, 1.0)])


def test_glob_is_policy_style_and_not_regex():
    assert match_glob("s3:*", "S3:GetObject", True) and match_glob("arn:aws:s3:::b/*", "arn:aws:s3:::b/k/x")
    assert not match_glob("s3:Get?bject", "s3:GetObject2") and match_glob("a*b*c", "aXXbYYc") and not match_glob("a.c", "abc")
    assert match_glob("(a+)+$", "(a+)+$")                                        # regex metacharacters are literal; no catastrophic backtracking


# ------------------------------------------------------------------ collectors
def test_aws_collector_extracts_principals_policies_trust_and_evidence(awsm):
    kinds = {n.kind for n in awsm.nodes.values()}
    assert {"user", "group", "role", "policy", "account"} <= kinds
    alice = awsm.nodes[arn("user", "alice")]
    assert alice.evidence.locator.startswith("UserDetailList[") and alice.evidence.scope == A
    trust = [e for e in awsm.edges if e.type == "TRUSTS" and e.src == arn("role", "AuditRole")][0]
    assert trust.conditions == ["Bool:aws:MultiFactorAuthPresent"] and trust.evidence.locator.endswith("Statement[0]")
    assert any(e.type == "MEMBER_OF" and e.src == arn("user", "alice") and e.dst == arn("group", "Developers") for e in awsm.edges)
    assert any("not collected" in c for cs in awsm.caveats.values() for c in cs)


def test_collectors_reject_wrong_documents():
    with pytest.raises(CollectorError):
        aws.collect({"hello": "world"})
    with pytest.raises(CollectorError):
        kubernetes.collect({"kind": "List", "items": []})
    with pytest.raises(CollectorError):
        linux.collect({"nope": 1})


def test_linux_collector_never_keeps_password_hashes_and_reports_what_it_skips(linm):
    assert "hashhashhash" not in str([n.attrs for n in linm.nodes.values()]) and "$6$" not in str([p.document for p in linm.policies.values()])
    b = linux.collect(LINUX, 1.0)
    assert any("password hash" in w for w in b.warnings) and any("unsupported construct" in w for w in b.warnings)


# ------------------------------------------------------------------ AWS evaluation semantics
def test_aws_allow_deny_boundary_conditions_and_unknown(awsm):
    eng = PermissionEngine(awsm)
    ev = lambda u, a, r="*": eng.evaluate(arn("user", u), a, r)
    assert ev("bob", "s3:GetObject").result == ALLOWED
    assert ev("eve", "iam:DeleteUser").result == DENIED and "explicit Deny" in " ".join(ev("eve", "iam:DeleteUser").trace)
    assert ev("eve", "s3:GetObject").result == ALLOWED
    f = ev("frank", "s3:GetObject", "arn:aws:s3:::b/k")
    assert f.result == CONDITIONAL and f.conditions == ["IpAddress:aws:SourceIp"]            # never ALLOWED while a condition is unevaluated
    d1, d2 = ev("dave", "s3:GetObject"), ev("dave", "iam:CreateUser")
    assert d1.result == ALLOWED and d2.result == DENIED and "boundary" in " ".join(d2.trace)  # Allow iam:* is cut by the S3-only boundary
    assert ev("alice", "sts:AssumeRole", arn("role", "DeployRole")).result == ALLOWED          # via the Developers GROUP policy
    assert ev("alice", "ec2:RunInstances").result == DENIED and ev("alice", "ec2:RunInstances").confidence >= 0.8
    assert ev("alice", "s3:GetObject").unresolved_context and any("service control" in c for c in ev("alice", "s3:GetObject").unresolved_context)


def test_aws_missing_policy_document_is_unknown_not_denied():
    doc = aws_doc()
    doc["UserDetailList"][0]["AttachedManagedPolicies"].append({"PolicyName": "Ghost", "PolicyArn": f"arn:aws:iam::{A}:policy/Ghost"})
    b = aws.collect(doc, 1.0)
    assert any("UNKNOWN" in w for w in b.warnings)
    eng = PermissionEngine(IdentityModel.from_bundles([b]))
    assert eng.evaluate(arn("user", "alice"), "ec2:RunInstances", "*").result == UNKNOWN


def test_aws_notaction_and_policy_variables():
    doc = {"UserDetailList": [{"UserName": "n", "Arn": arn("user", "n"), "GroupList": [], "AttachedManagedPolicies": [], "UserPolicyList": [
        {"PolicyName": "p", "PolicyDocument": {"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
                                                               {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::home/${aws:username}/*"}]}}]}]}
    eng = PermissionEngine(IdentityModel.from_bundles([aws.collect(doc, 1.0)]))
    assert eng.evaluate(arn("user", "n"), "ec2:Describe*", "*").result == ALLOWED
    assert eng.evaluate(arn("user", "n"), "iam:CreateUser", "*").result == DENIED
    v = eng.evaluate(arn("user", "n"), "s3:GetObject", "arn:aws:s3:::home/n/x")
    assert v.result == ALLOWED or v.result == CONDITIONAL                                     # NotAction Allow covers s3 too; variable path alone would be CONDITIONAL


# ------------------------------------------------------------------ Kubernetes + Linux evaluation
def test_k8s_rbac_scoping_aggregation_and_resource_names(k8sm):
    eng = PermissionEngine(k8sm)
    sa = lambda n: f"k8s:prod:serviceaccount/app/{n}"
    assert eng.evaluate(sa("web"), "get", "core/pods", {"namespace": "app"}).result == ALLOWED
    assert eng.evaluate(sa("web"), "get", "core/pods", {"namespace": "other"}).result == DENIED          # RoleBinding is namespace-scoped
    assert eng.evaluate(sa("web"), "delete", "core/pods", {"namespace": "app"}).result == DENIED
    assert eng.evaluate(sa("web"), "get", "core/secrets", {"namespace": "app"}).result == ALLOWED          # via system:authenticated group binding
    assert eng.evaluate(sa("worker"), "get", "core/configmaps", {"namespace": "app"}).result == CONDITIONAL
    assert eng.evaluate(sa("worker"), "get", "core/configmaps", {"namespace": "app", "name": "app-config"}).result == ALLOWED
    assert eng.evaluate(sa("worker"), "get", "core/configmaps", {"namespace": "app", "name": "other"}).result == DENIED
    assert eng.evaluate(sa("ops"), "delete", "apps/deployments", {"namespace": "x"}).result == ALLOWED
    agg = k8sm.policies["k8s:prod:clusterrole/agg"].document["rules"]
    assert agg and agg[0]["resources"] == ["secrets"]                                                     # aggregationRule resolved


def test_linux_sudo_semantics(linm):
    eng = PermissionEngine(linm)
    u = lambda n: f"linux:web01:user:{n}"
    assert eng.evaluate(u("svc-deploy"), "sudo", "ALL", {"runas": "root"}).result == ALLOWED               # NOPASSWD
    a = eng.evaluate(u("alice"), "sudo", "ALL", {"runas": "root"})
    assert a.result == CONDITIONAL and "password" in a.conditions[0]                                       # via %sudo, password required
    assert eng.evaluate(u("bob"), "sudo", "ALL", {"runas": "root"}).result == DENIED
    assert eng.evaluate(u("bob"), "sudo", "/usr/bin/systemctl restart app", {"runas": "root"}).result == CONDITIONAL   # command allowed, but bob's rule has no NOPASSWD
    for other in ("/usr/bin/systemctl stop app", "/usr/bin/systemctl restart sshd", "/usr/bin/systemctl", "/usr/bin/systemctl restart app --force"):
        assert eng.evaluate(u("bob"), "sudo", other, {"runas": "root"}).result == DENIED, other            # listed arguments are part of the grant


def test_linux_sudo_argument_forms():
    doc = {"host": "h", "passwd": "dev:x:1001:1001::/home/dev:/bin/bash\n", "group": "",
           "sudoers": ['dev ALL=(root) NOPASSWD: /bin/ls, /usr/bin/id "", /bin/chown app\\:app /srv/*\n']}
    eng = PermissionEngine(IdentityModel.from_bundles([linux.collect(doc, 1.0)]))
    run = lambda cmd: eng.evaluate("linux:h:user:dev", "sudo", cmd, {"runas": "root"}).result
    assert [run(c) for c in ("/bin/ls", "/bin/ls -la /root", "/usr/bin/id", "/bin/chown app:app /srv/data")] == [ALLOWED] * 4
    assert [run(c) for c in ("/usr/bin/id root", "/bin/chown root:root /srv/data", "/bin/chown app:app /etc/shadow")] == [DENIED] * 3


# ------------------------------------------------------------------ paths, blast radius, findings
def test_aws_attack_paths_are_classified_and_explainable(awsm):
    view = GraphView(awsm)
    paths = view.paths_from(arn("user", "alice"))
    p = next(x for x in paths if x["target"] == arn("role", "DeployRole"))
    assert p["classification"] == "VERIFIED_CONFIGURATION_PATH" and p["hops"] == 1 and p["capability"] == "aws.admin"
    assert p["steps"][0]["edge_type"] == "CAN_ASSUME_ROLE" and p["steps"][0]["evidence"]["locator"].endswith("AssumeRolePolicyDocument.Statement[0]")
    assert p["prerequisites"] and p["assumptions"] and p["remediation"] and p["confidence"] > 0
    assert "reachability is derived from collected configuration only; no step was executed or tested" in p["assumptions"]
    bob = [x for x in view.paths_from(arn("user", "carol")) if "self-modification" in x["capability"]]
    assert bob and bob[0]["classification"] == "INFERRED_PATH"                                              # AttachUserPolicy on itself
    cond = [x for x in GraphView(awsm).paths_from(arn("user", "dave"))]
    assert all(x["target"] != arn("role", "AuditRole") for x in cond)                                        # AuditRole trusts only bob


def test_conditional_trust_makes_conditional_path(awsm):
    view = GraphView(awsm)
    # bob is admin himself, so test the edge class directly
    e = [x for x in view.derived if x.type == "CAN_ASSUME_ROLE" and x.dst == arn("role", "AuditRole")]
    assert e and e[0].conditions == ["Bool:aws:MultiFactorAuthPresent"] and e[0].status == "inferred"


def test_k8s_pod_create_path_and_choke_points(k8sm):
    view = GraphView(k8sm)
    worker, ops = "k8s:prod:serviceaccount/app/worker", "k8s:prod:serviceaccount/app/ops"
    paths = view.paths_from(worker)
    p = next(x for x in paths if x["target"] == ops)
    assert p["classification"] == "INFERRED_PATH" and p["steps"][0]["edge_type"] == "CAN_IMPERSONATE" and "pod" in p["steps"][0]["mechanism"]
    web = view.paths_from("k8s:prod:serviceaccount/app/web")
    assert not [x for x in web if x["target"] == ops]                                                      # web can only read pods: no path to ops
    # worker reaches ops directly AND through the (also pod-creating) default service account: no single edge cuts it, and the engine must not claim one does
    assert view.choke_points(worker, ops) == {"nodes": [], "edges": []}
    from siorf.identity.analysis import apply_changes
    assert simulate(k8sm, [{"op": "remove_edge", "type": "CAN_IMPERSONATE", "src": worker, "dst": ops}])["remaining"]                  # removing the direct edge leaves the path


def test_choke_point_found_when_a_single_edge_really_cuts_the_path(awsm):
    v = GraphView(awsm)
    c = v.choke_points(arn("user", "alice"), arn("role", "DeployRole"))
    assert c["edges"] and "CAN_ASSUME_ROLE" in c["edges"][0]                                    # alice -> DeployRole has exactly one route


def test_linux_path_conditional_on_password(linm):
    view = GraphView(linm)
    ps = view.paths_from("linux:web01:user:alice")
    root = [p for p in ps if p["capability"] == "linux.root"]
    assert root and all(p["classification"] in ("CONDITIONAL_PATH", "VERIFIED_CONFIGURATION_PATH") for p in root)
    assert any(p["classification"] == "CONDITIONAL_PATH" for p in root)


def test_blast_radius_separates_direct_indirect_conditional_and_states_its_limits(awsm):
    view = GraphView(awsm)
    br = view.blast_radius(arn("user", "alice"))
    levels = {r["name"]: r["level"] for r in br["reachable_identities"]}
    assert levels["Developers"] == "direct" and levels["DeployRole"] == "indirect"
    assert br["unbounded_scopes"] >= 1 and "not enumerated" in br["coverage_note"]
    assert br["permission_scopes"]


def test_graph_algorithms_scc_and_centrality(awsm):
    from siorf.identity.model import Edge
    m = awsm.clone()
    m.add_edge(Edge("CAN_ASSUME_ROLE", arn("role", "DeployRole"), arn("user", "alice"), "observed", [], "derived-rule"))
    v = GraphView(m)
    assert any(arn("user", "alice") in c and arn("role", "DeployRole") in c for c in v.sccs())              # mutual reachability found
    cb = v.betweenness()
    assert cb is not None and max(cb.values()) >= 0


def test_privilege_findings_are_explained_and_evidenced(awsm, k8sm, linm):
    f = privilege_findings(GraphView(awsm))
    rules = {x["rule_id"] for x in f}
    assert {"privileged_identity", "shadow_admin", "public_trust", "cross_account_trust", "service_identity_privilege", "stale_privilege", "toxic_combination"} <= rules
    for x in f:
        assert x["explanation"] and x["remediation"] and x["evidence"] is not None and x["supporting"] is not None
    pub = next(x for x in f if x["rule_id"] == "public_trust")
    assert pub["severity"] == "critical" and pub["evidence"]
    kr = {x["rule_id"] for x in privilege_findings(GraphView(k8sm))}
    assert {"broad_group_binding", "privileged_identity", "privileged_workload_privileged_sa", "default_serviceaccount_privileged"} <= kr      # every rule, not "any one of them"
    lr = {x["rule_id"] for x in privilege_findings(GraphView(linm))}
    assert {"uid0_non_root", "sudo_all_nopasswd"} <= lr


# ------------------------------------------------------------------ what-if
def test_simulation_removes_paths_without_touching_the_original(awsm):
    before_edges = len(awsm.edges)
    r = simulate(awsm, [{"op": "remove_trust", "role": arn("role", "DeployRole"), "principal": f"aws:account:{A}"}])
    assert r["live_systems_modified"] is False and len(awsm.edges) == before_edges
    assert any(p["start"] == arn("user", "alice") and p["target"] == arn("role", "DeployRole") for p in r["eliminated"])
    r2 = simulate(awsm, [{"op": "remove_membership", "member": arn("user", "alice"), "group": arn("group", "Developers")}])
    assert any(p["start"] == arn("user", "alice") for p in r2["eliminated"])
    assert any(i["principal"] == arn("user", "alice") and i["lost_groups"] for i in r2["operational_impact"])
    r3 = simulate(awsm, [{"op": "detach_policy", "principal": arn("user", "carol"), "policy": f"arn:aws:iam::{A}:policy/PolicyWriter"}])
    assert not any(p["start"] == arn("user", "carol") for p in r3["remaining"])
    with pytest.raises(ValueError):
        apply_changes(awsm, [{"op": "format_disk"}])


def test_policy_write_over_others_is_summarised_not_exploded_and_truncation_is_reported(awsm, monkeypatch):
    stats = {}
    from siorf.identity.analysis import derive_edges
    edges = derive_edges(awsm, PermissionEngine(awsm), stats)
    assert stats["truncated"] is False and stats["policy_write"]
    carol = stats["policy_write"][arn("user", "carol")]
    assert carol["targets"] >= 5 and carol["actions"] == ["iam:AttachUserPolicy"]
    # carol's policy-write over OTHER users produced no per-target edges; only her self-escalation edge exists
    assert [e for e in edges if e.src == arn("user", "carol")] and all(e.dst == arn("user", "carol") for e in edges if e.src == arn("user", "carol") and e.type == "CAN_MODIFY")
    f = privilege_findings(GraphView(awsm))
    assert any(x["rule_id"] == "shadow_admin" and x["principal"] == arn("user", "carol") for x in f)
    import siorf.identity.analysis as an_mod
    monkeypatch.setattr(an_mod, "MAX_DERIVED", 2)
    s2 = {}
    derive_edges(awsm, PermissionEngine(awsm), s2)
    assert s2["truncated"] is True                                                           # a capped derivation is flagged, never silent
    assert GraphView(awsm).derive_stats["truncated"] is True


def test_simulation_with_no_effect_changes_nothing(awsm):
    r = simulate(awsm, [{"op": "remove_membership", "member": arn("user", "bob"), "group": arn("group", "Developers")}])
    assert not r["eliminated"] and "no effect" in r["applied"][0]
