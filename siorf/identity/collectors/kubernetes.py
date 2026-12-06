"""Kubernetes RBAC collector (read-only).

Input: the JSON of `kubectl get serviceaccounts,roles,rolebindings,clusterroles,clusterrolebindings,pods,deployments,... -A -o json`
(a `List`), a dict {"items": [...]}, or a list of such documents. `fetch_live` issues only list calls through the official client.

Modelled: ServiceAccounts, Roles/ClusterRoles (with aggregationRule resolved), RoleBindings/ClusterRoleBindings (User, Group and
ServiceAccount subjects), the built-in group memberships of service accounts, and workload -> service-account associations.
Not collected (caveats): admission controllers, webhook/ABAC authorizers, NetworkPolicies, node-level credentials, and any identity that
lives outside the cluster (OIDC users appear only as the names bindings reference).
"""
from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

from siorf.identity.model import Attachment, Bundle, Edge, Evidence, Node, Policy, as_list, need

SOURCE = "kubernetes:rbac.authorization.k8s.io/v1"
CAVEATS = ["Only RBAC was evaluated: webhook/ABAC authorizers and admission controllers were not collected",
           "Users and groups outside the cluster are known only by the names that bindings reference"]
WORKLOADS = {"Pod": ("spec",), "Deployment": ("spec", "template", "spec"), "StatefulSet": ("spec", "template", "spec"),
             "DaemonSet": ("spec", "template", "spec"), "Job": ("spec", "template", "spec"), "CronJob": ("spec", "jobTemplate", "spec", "template", "spec"),
             "ReplicaSet": ("spec", "template", "spec")}


def fetch_live(kubeconfig: Optional[str] = None, context: Optional[str] = None) -> Dict[str, Any]:
    """Read-only list calls only (needs list on the RBAC kinds, serviceaccounts and the workload kinds)."""
    from kubernetes import client, config  # lazy: parsers/tests do not need the client
    if kubeconfig or context:
        config.load_kube_config(config_file=kubeconfig, context=context)
    else:
        try:
            config.load_incluster_config()
        except Exception:
            config.load_kube_config()
    api, rbac, apps, batch = client.ApiClient(), client.RbacAuthorizationV1Api(), client.AppsV1Api(), client.BatchV1Api()
    core = client.CoreV1Api()
    items: List[Any] = []
    for fn in (core.list_service_account_for_all_namespaces, core.list_pod_for_all_namespaces, rbac.list_role_for_all_namespaces, rbac.list_role_binding_for_all_namespaces,
               rbac.list_cluster_role, rbac.list_cluster_role_binding, apps.list_deployment_for_all_namespaces, apps.list_stateful_set_for_all_namespaces,
               apps.list_daemon_set_for_all_namespaces, batch.list_job_for_all_namespaces, batch.list_cron_job_for_all_namespaces):
        res = api.sanitize_for_serialization(fn())
        kind = (res.get("kind") or "").removesuffix("List")
        for it in res.get("items", []):
            it.setdefault("kind", kind)
            items.append(it)
    return {"kind": "List", "items": items}


def _items(payload: Any) -> List[Dict[str, Any]]:
    docs = payload if isinstance(payload, list) and payload and all(isinstance(p, dict) and ("items" in p or "kind" in p) for p in payload) else [payload]
    out: List[Dict[str, Any]] = []
    for d in docs:
        need(isinstance(d, dict), "expected a Kubernetes List object")
        if "items" in d:
            out += [x for x in as_list(d["items"]) if isinstance(x, dict)]
        elif d.get("kind"):
            out.append(d)
    need(out, "no Kubernetes objects found in the document")
    return out


def collect(payload: Any, cluster: str = "cluster", collected_at: Optional[float] = None) -> Bundle:
    items = _items(payload)
    ts = collected_at or time.time()
    b = Bundle("kubernetes", cluster, ts, caveats=list(CAVEATS))

    def ev(i: int, kind: str) -> Evidence:
        return Evidence(SOURCE, f"items[{i}] ({kind})", ts, scope=cluster)

    def meta(o: Dict[str, Any]):
        m = o.get("metadata") or {}
        return m.get("name", ""), m.get("namespace", "")

    def sa_key(ns: str, name: str) -> str:
        return f"k8s:{cluster}:serviceaccount/{ns}/{name}"

    def role_key(kind: str, ns: str, name: str) -> str:
        return f"k8s:{cluster}:clusterrole/{name}" if kind == "ClusterRole" else f"k8s:{cluster}:role/{ns}/{name}"

    roles: Dict[str, Dict[str, Any]] = {}
    for i, o in enumerate(items):
        kind, (name, ns) = o.get("kind"), meta(o)
        if kind == "ServiceAccount":
            b.add_node(Node(sa_key(ns, name), "service_account", f"{ns}/{name}", "kubernetes", {"namespace": ns, "automount": o.get("automountServiceAccountToken"), "implicit_default": name == "default"}, ev(i, kind)))
        elif kind in ("Role", "ClusterRole"):
            key = role_key(kind, ns, name)
            roles[key] = {"obj": o, "i": i, "kind": kind, "ns": ns, "name": name}
    # ClusterRole aggregation: effective rules = own rules + rules of every ClusterRole whose labels match a selector
    for key, r in roles.items():
        o = r["obj"]
        rules = list(o.get("rules") or [])
        sources: List[str] = []
        agg = (o.get("aggregationRule") or {}).get("clusterRoleSelectors") or []
        if r["kind"] == "ClusterRole" and agg:
            for okey, other in roles.items():
                if okey == key or other["kind"] != "ClusterRole":
                    continue
                labels = (other["obj"].get("metadata") or {}).get("labels") or {}
                if any(all(labels.get(k) == v for k, v in (sel.get("matchLabels") or {}).items()) and (sel.get("matchLabels") or sel.get("matchExpressions")) for sel in agg):
                    rules += list(other["obj"].get("rules") or [])
                    sources.append(okey)
        node_kind_name = f"ClusterRole/{r['name']}" if r["kind"] == "ClusterRole" else f"{r['ns']}/{r['name']}"
        b.add_node(Node(key, "role", node_kind_name, "kubernetes", {"namespace": r["ns"] or None, "role_kind": r["kind"], "aggregated_from": sources}, ev(r["i"], r["kind"])))
        b.policies[key] = Policy(key, node_kind_name, "kubernetes", "rbac-role", {"rules": rules, "namespace": r["ns"] or None, "role_kind": r["kind"]}, ev(r["i"], r["kind"]))
        for s in sources:
            b.add_edge(Edge("INHERITS_PERMISSION", key, s, "observed", [], "configuration", ev(r["i"], "aggregationRule"), {"mechanism": "aggregationRule"}))

    def subject_node(s: Dict[str, Any], binding_ns: str, i: int) -> Optional[str]:
        sk, nm = s.get("kind"), s.get("name", "")
        if sk == "ServiceAccount":
            ns = s.get("namespace") or binding_ns
            key = sa_key(ns, nm)
            b.add_node(Node(key, "service_account", f"{ns}/{nm}", "kubernetes", {"namespace": ns, "referenced_by_binding_only": True, "implicit_default": nm == "default"}, ev(i, "subject")))
            return key
        if sk == "User":
            key = f"k8s:{cluster}:user/{nm}"
            b.add_node(Node(key, "user", nm, "kubernetes", {"external": True}, ev(i, "subject")))
            return key
        if sk == "Group":
            key = f"k8s:{cluster}:group/{nm}"
            b.add_node(Node(key, "group", nm, "kubernetes", {"external": not nm.startswith("system:"), "builtin": nm.startswith("system:")}, ev(i, "subject")))
            return key
        b.warnings.append(f"binding subject of unsupported kind {sk!r} ignored")
        return None

    for i, o in enumerate(items):
        kind = o.get("kind")
        if kind not in ("RoleBinding", "ClusterRoleBinding"):
            continue
        name, ns = meta(o)
        ref = o.get("roleRef") or {}
        rkey = role_key(ref.get("kind", ""), ns, ref.get("name", ""))
        if rkey not in roles:
            b.warnings.append(f"{kind} {ns}/{name} references {ref.get('kind')} {ref.get('name')} that is not in the export: its permissions are UNKNOWN")
            continue
        for j, s in enumerate(as_list(o.get("subjects"))):
            skey = subject_node(s, ns, i)
            if not skey:
                continue
            scope = ns if kind == "RoleBinding" else ""
            e = ev(i, f"{kind}.subjects[{j}]")
            b.attachments.append(Attachment(skey, rkey, "identity", e, scope))
            b.add_edge(Edge("BOUND_TO", rkey, skey, "observed", [], "configuration", e, {"binding": f"{ns}/{name}" if ns else name, "binding_kind": kind, "namespace_scope": scope or None}))
    # built-in group membership of service accounts (Kubernetes authenticator semantics, not a collected fact)
    for key, n in list(b.nodes.items()):
        if n.kind == "service_account":
            ns = n.attrs.get("namespace", "")
            for gname in ("system:serviceaccounts", f"system:serviceaccounts:{ns}", "system:authenticated"):
                gkey = f"k8s:{cluster}:group/{gname}"
                b.add_node(Node(gkey, "group", gname, "kubernetes", {"builtin": True}, Evidence("kubernetes:authenticator-semantics", gname, ts, scope=cluster)))
                b.add_edge(Edge("MEMBER_OF", key, gkey, "observed", [], "builtin-semantics", Evidence("kubernetes:authenticator-semantics", gname, ts, scope=cluster)))
    for i, o in enumerate(items):
        kind = o.get("kind")
        if kind not in WORKLOADS:
            continue
        name, ns = meta(o)
        spec = o
        for part in WORKLOADS[kind]:
            spec = (spec or {}).get(part) or {}
        sa = spec.get("serviceAccountName") or spec.get("serviceAccount") or "default"
        wkey = f"k8s:{cluster}:{kind.lower()}/{ns}/{name}"
        b.add_node(Node(wkey, "k8s_resource", f"{kind} {ns}/{name}", "kubernetes", {"namespace": ns, "workload_kind": kind, "host_network": spec.get("hostNetwork"), "privileged": any(((c.get("securityContext") or {}).get("privileged")) for c in as_list(spec.get("containers")))}, ev(i, kind)))
        skey = sa_key(ns, sa)
        b.add_node(Node(skey, "service_account", f"{ns}/{sa}", "kubernetes", {"namespace": ns, "implicit_default": sa == "default"}, ev(i, f"{kind}.serviceAccountName")))
        b.add_edge(Edge("RUNS_AS", wkey, skey, "observed", [], "configuration", ev(i, f"{kind}.serviceAccountName")))
    return b
