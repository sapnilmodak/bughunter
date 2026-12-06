"""Normalised identity data produced by collectors and consumed by the permission, graph and path engines.

A `Bundle` is what ONE collection run learned about ONE provider scope (an AWS account, a Kubernetes cluster, a Linux host). Every
node, edge and policy carries `evidence` (where in the source document it came from), so nothing in the graph is un-sourced.
Credentials are never part of a Bundle: collectors drop password hashes, keys, tokens and secrets before they build one.
"""
from __future__ import annotations

import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

COLLECTOR_VERSION = "identity-collectors/1"
PROVIDERS = ("aws", "kubernetes", "linux", "active_directory", "entra", "azure", "gcp")   # providers with a collector in this codebase

# node kind -> canonical (Phase 1) asset type
ASSET_TYPE = {"user": "identity", "service_account": "service_account", "group": "group", "role": "role", "policy": "policy",
              "account": "tenant", "resource": "cloud_resource", "k8s_resource": "kubernetes_resource", "host": "server", "scope": "cloud_resource"}


def doc_hash(doc: Any) -> str:
    return hashlib.sha256(json.dumps(doc, sort_keys=True, default=str, separators=(",", ":")).encode()).hexdigest()


@dataclass
class Evidence:
    source: str                     # e.g. 'aws:iam:get-account-authorization-details', 'kubernetes:rbac.authorization.k8s.io/v1', 'linux:/etc/sudoers'
    locator: str                    # JSON pointer-ish path / line reference inside that source
    collected_at: float
    collector: str = COLLECTOR_VERSION
    scope: str = ""                 # account id / cluster / host

    def as_dict(self) -> Dict[str, Any]:
        return {"source": self.source, "locator": self.locator, "collected_at": self.collected_at, "collector": self.collector, "scope": self.scope}


@dataclass
class Node:
    key: str                        # provider-qualified immutable id (ARN, k8s UID-ish path, host:user)
    kind: str                       # user | service_account | group | role | policy | account | resource | k8s_resource | host
    name: str
    provider: str
    attrs: Dict[str, Any] = field(default_factory=dict)
    evidence: Optional[Evidence] = None

    @property
    def asset_type(self) -> str:
        return ASSET_TYPE[self.kind]


@dataclass
class Edge:
    type: str                       # one of the registered Phase 1/2 relationship types
    src: str
    dst: str
    status: str = "observed"        # observed = stated by provider configuration; inferred = derived by an analysis rule
    conditions: List[str] = field(default_factory=list)   # unevaluated condition keys/descriptions: non-empty => CONDITIONAL
    method: str = "configuration"
    evidence: Optional[Evidence] = None
    detail: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Policy:
    key: str
    name: str
    provider: str
    kind: str                       # managed | inline | boundary | trust | rbac-role | sudo
    document: Dict[str, Any]
    evidence: Optional[Evidence] = None

    @property
    def digest(self) -> str:
        return doc_hash(self.document)


@dataclass
class Attachment:
    principal: str                  # node key
    policy: str                     # policy key
    role: str = "identity"          # identity | boundary | trust
    evidence: Optional[Evidence] = None
    scope: str = ""                 # k8s: namespace a RoleBinding limits the role to; azure/gcp: the resource scope the assignment/binding applies to ('' = cluster-wide / n.a.)
    condition: Optional[Dict[str, Any]] = None   # azure ABAC condition / gcp binding condition (unevaluated => CONDITIONAL)


@dataclass
class Bundle:
    provider: str
    scope: str
    collected_at: float = field(default_factory=time.time)
    nodes: Dict[str, Node] = field(default_factory=dict)
    edges: List[Edge] = field(default_factory=list)
    policies: Dict[str, Policy] = field(default_factory=dict)
    attachments: List[Attachment] = field(default_factory=list)
    caveats: List[str] = field(default_factory=list)      # what this collection could NOT see (never silently dropped)
    warnings: List[str] = field(default_factory=list)

    def add_node(self, n: Node) -> Node:
        return self.nodes.setdefault(n.key, n)

    def add_edge(self, e: Edge) -> None:
        self.edges.append(e)

    def stats(self) -> Dict[str, int]:
        return {"nodes": len(self.nodes), "edges": len(self.edges), "policies": len(self.policies), "attachments": len(self.attachments)}


class CollectorError(Exception):
    """The source document is unusable (wrong shape / not the provider's format). Fails the job with this message."""


def need(cond: bool, msg: str) -> None:
    if not cond:
        raise CollectorError(msg)


def as_list(v: Any) -> List[Any]:
    """IAM allows a scalar or a list in most policy fields."""
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def match_glob(pattern: str, value: str, case_insensitive: bool = False) -> bool:
    """Policy-style wildcard match: '*' = any run of characters, '?' = exactly one. Iterative (no regex => no ReDoS)."""
    if case_insensitive:
        pattern, value = pattern.lower(), value.lower()
    p = v = 0
    star, mark = -1, 0
    while v < len(value):
        if p < len(pattern) and (pattern[p] == "?" or pattern[p] == value[v]):
            p += 1
            v += 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark = p, v
            p += 1
        elif star != -1:
            p = star + 1
            mark += 1
            v = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)
