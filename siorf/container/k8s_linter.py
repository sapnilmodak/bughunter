"""
Kubernetes Manifest Linter - static misconfiguration and RBAC-over-permission
scanning of uploaded K8s YAML manifests. Uses yaml.safe_load_all exclusively
(never yaml.load) since manifests are untrusted user uploads.
"""

from typing import Any, Dict, List

import yaml

from siorf.container.models import K8sFinding
from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "Job", "CronJob", "ReplicaSet"}
_DANGEROUS_CAPABILITIES = {"ALL", "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_MODULE"}
_SENSITIVE_HOST_PATHS = {"/", "/etc", "/var/run/docker.sock", "/proc", "/root", "/boot"}


class K8sLinter:
    """Runs all K8s-manifest lint rules over one or more parsed YAML documents."""

    def __init__(self) -> None:
        self.logger = Logger.get_logger(__name__)

    def lint(self, content: str) -> List[K8sFinding]:
        try:
            documents = [d for d in yaml.safe_load_all(content) if d]
        except yaml.YAMLError as exc:
            raise ValueError(f"Invalid YAML: {exc}") from exc

        findings: List[K8sFinding] = []
        for doc_index, doc in enumerate(documents):
            if not isinstance(doc, dict):
                continue
            kind = doc.get("kind", "")
            if kind in _WORKLOAD_KINDS:
                findings.extend(self._lint_workload(doc, kind, doc_index))
            elif kind in ("Role", "ClusterRole"):
                findings.extend(self._lint_role(doc, kind, doc_index))
            elif kind in ("RoleBinding", "ClusterRoleBinding"):
                findings.extend(self._lint_role_binding(doc, kind, doc_index))
        return findings

    def count_documents(self, content: str) -> int:
        try:
            return len([d for d in yaml.safe_load_all(content) if d])
        except yaml.YAMLError:
            return 0

    def _pod_spec_of(self, doc: Dict[str, Any], kind: str) -> Dict[str, Any]:
        if kind == "Pod":
            return doc.get("spec", {}) or {}
        if kind == "CronJob":
            # CronJob nests an extra level versus other controllers:
            # spec.jobTemplate.spec.template.spec (CronJob -> Job spec -> Pod template -> Pod spec).
            job_spec = ((doc.get("spec", {}) or {}).get("jobTemplate", {}) or {}).get("spec", {}) or {}
            return (job_spec.get("template", {}) or {}).get("spec", {}) or {}
        return ((doc.get("spec", {}) or {}).get("template", {}) or {}).get("spec", {}) or {}

    def _resource_name(self, doc: Dict[str, Any]) -> str:
        return (doc.get("metadata", {}) or {}).get("name", "<unnamed>")

    def _lint_workload(self, doc: Dict[str, Any], kind: str, doc_index: int) -> List[K8sFinding]:
        out: List[K8sFinding] = []
        name = self._resource_name(doc)
        pod_spec = self._pod_spec_of(doc, kind)

        if pod_spec.get("hostNetwork"):
            out.append(K8sFinding(
                rule_id="host_network", severity="high",
                description="Pod uses hostNetwork - it shares the node's network namespace",
                resource_kind=kind, resource_name=name, document_index=doc_index,
                path="spec.hostNetwork",
            ))
        if pod_spec.get("hostPID"):
            out.append(K8sFinding(
                rule_id="host_pid", severity="high",
                description="Pod uses hostPID - it can see and interact with host processes",
                resource_kind=kind, resource_name=name, document_index=doc_index,
                path="spec.hostPID",
            ))
        if pod_spec.get("hostIPC"):
            out.append(K8sFinding(
                rule_id="host_ipc", severity="medium",
                description="Pod uses hostIPC - it shares the host's IPC namespace",
                resource_kind=kind, resource_name=name, document_index=doc_index,
                path="spec.hostIPC",
            ))
        if pod_spec.get("automountServiceAccountToken") is not False:
            out.append(K8sFinding(
                rule_id="service_account_token_automount", severity="low",
                description=(
                    "automountServiceAccountToken is not explicitly false - the pod's "
                    "service account token is mounted even if the workload doesn't need "
                    "API server access"
                ),
                resource_kind=kind, resource_name=name, document_index=doc_index,
                path="spec.automountServiceAccountToken",
            ))

        for vol in pod_spec.get("volumes", []) or []:
            host_path = (vol.get("hostPath") or {}).get("path")
            if host_path and host_path in _SENSITIVE_HOST_PATHS:
                out.append(K8sFinding(
                    rule_id="sensitive_hostpath_mount", severity="critical",
                    description=f"Volume mounts sensitive host path '{host_path}'",
                    resource_kind=kind, resource_name=name, document_index=doc_index,
                    path=f"spec.volumes[{vol.get('name', '?')}].hostPath",
                ))

        pod_sec_ctx = pod_spec.get("securityContext", {}) or {}
        for c_index, container in enumerate(pod_spec.get("containers") or []):
            out.extend(self._lint_container(
                container, kind, name, doc_index, c_index, pod_sec_ctx, "containers"
            ))
        for c_index, container in enumerate(pod_spec.get("initContainers") or []):
            out.extend(self._lint_container(
                container, kind, name, doc_index, c_index, pod_sec_ctx, "initContainers"
            ))
        return out

    def _lint_container(
        self, container: Dict[str, Any], kind: str, resource_name: str,
        doc_index: int, c_index: int, pod_sec_ctx: Dict[str, Any], container_field: str,
    ) -> List[K8sFinding]:
        out: List[K8sFinding] = []
        cname = container.get("name", f"container[{c_index}]")
        path_prefix = f"spec.{container_field}[{c_index}]"
        # Kubernetes applies pod-level spec.securityContext fields to every
        # container unless the container defines its own - merge with
        # container-level values taking precedence, so a manifest that sets
        # runAsNonRoot/runAsUser once at the pod level (the idiomatic
        # pattern) isn't flagged as if it were never set at all. Note:
        # allowPrivilegeEscalation and readOnlyRootFilesystem are
        # container-only fields in the real K8s API (no pod-level
        # equivalent), so they intentionally only ever read container-level.
        container_sec_ctx = container.get("securityContext", {}) or {}
        pod_only_valid_sec_ctx = {
            k: v for k, v in pod_sec_ctx.items()
            if k not in ("allowPrivilegeEscalation", "readOnlyRootFilesystem")
        }
        sec_ctx = {**pod_only_valid_sec_ctx, **container_sec_ctx}

        if sec_ctx.get("privileged"):
            out.append(K8sFinding(
                rule_id="privileged_container", severity="critical",
                description=f"Container '{cname}' runs as privileged",
                resource_kind=kind, resource_name=resource_name, document_index=doc_index,
                path=f"{path_prefix}.securityContext.privileged",
            ))
        if sec_ctx.get("runAsUser") == 0:
            out.append(K8sFinding(
                rule_id="run_as_root_uid", severity="high",
                description=f"Container '{cname}' explicitly sets runAsUser: 0 (root)",
                resource_kind=kind, resource_name=resource_name, document_index=doc_index,
                path=f"{path_prefix}.securityContext.runAsUser",
            ))
        if sec_ctx.get("runAsNonRoot") is not True:
            out.append(K8sFinding(
                rule_id="run_as_non_root_not_set", severity="medium",
                description=f"Container '{cname}' does not set runAsNonRoot: true",
                resource_kind=kind, resource_name=resource_name, document_index=doc_index,
                path=f"{path_prefix}.securityContext.runAsNonRoot",
            ))
        if sec_ctx.get("allowPrivilegeEscalation") is not False:
            out.append(K8sFinding(
                rule_id="privilege_escalation_not_disabled", severity="medium",
                description=f"Container '{cname}' does not set allowPrivilegeEscalation: false",
                resource_kind=kind, resource_name=resource_name, document_index=doc_index,
                path=f"{path_prefix}.securityContext.allowPrivilegeEscalation",
            ))
        if sec_ctx.get("readOnlyRootFilesystem") is not True:
            out.append(K8sFinding(
                rule_id="writable_root_filesystem", severity="low",
                description=f"Container '{cname}' does not set readOnlyRootFilesystem: true",
                resource_kind=kind, resource_name=resource_name, document_index=doc_index,
                path=f"{path_prefix}.securityContext.readOnlyRootFilesystem",
            ))

        caps_add = set((sec_ctx.get("capabilities", {}) or {}).get("add", []) or [])
        dangerous = caps_add & _DANGEROUS_CAPABILITIES
        if dangerous:
            out.append(K8sFinding(
                rule_id="dangerous_capability_added", severity="high",
                description=f"Container '{cname}' adds dangerous capabilities: {', '.join(sorted(dangerous))}",
                resource_kind=kind, resource_name=resource_name, document_index=doc_index,
                path=f"{path_prefix}.securityContext.capabilities.add",
            ))

        resources = container.get("resources", {}) or {}
        if not resources.get("limits"):
            out.append(K8sFinding(
                rule_id="missing_resource_limits", severity="low",
                description=f"Container '{cname}' has no resources.limits set",
                resource_kind=kind, resource_name=resource_name, document_index=doc_index,
                path=f"{path_prefix}.resources.limits",
            ))
        if not resources.get("requests"):
            out.append(K8sFinding(
                rule_id="missing_resource_requests", severity="info",
                description=f"Container '{cname}' has no resources.requests set",
                resource_kind=kind, resource_name=resource_name, document_index=doc_index,
                path=f"{path_prefix}.resources.requests",
            ))

        image = container.get("image", "")
        if image and (":" not in image.split("@")[0] or image.endswith(":latest")):
            out.append(K8sFinding(
                rule_id="unpinned_image_tag", severity="medium",
                description=f"Container '{cname}' image '{image}' uses 'latest' or no tag",
                resource_kind=kind, resource_name=resource_name, document_index=doc_index,
                path=f"{path_prefix}.image",
            ))
        return out

    def _lint_role(self, doc: Dict[str, Any], kind: str, doc_index: int) -> List[K8sFinding]:
        out: List[K8sFinding] = []
        name = self._resource_name(doc)
        for r_index, rule in enumerate(doc.get("rules", []) or []):
            resources = set(rule.get("resources", []) or [])
            verbs = set(rule.get("verbs", []) or [])
            api_groups = set(rule.get("apiGroups", []) or [])
            if "*" in resources and "*" in verbs:
                out.append(K8sFinding(
                    rule_id="wildcard_role_permission", severity="critical",
                    description=(
                        f"{kind} '{name}' grants all verbs on all resources "
                        f"(resources: ['*'], verbs: ['*'])"
                    ),
                    resource_kind=kind, resource_name=name, document_index=doc_index,
                    path=f"rules[{r_index}]",
                ))
            elif "*" in api_groups and ("*" in verbs or "*" in resources):
                out.append(K8sFinding(
                    rule_id="wildcard_api_group_permission", severity="high",
                    description=f"{kind} '{name}' grants broad access across all API groups",
                    resource_kind=kind, resource_name=name, document_index=doc_index,
                    path=f"rules[{r_index}]",
                ))
        return out

    def _lint_role_binding(self, doc: Dict[str, Any], kind: str, doc_index: int) -> List[K8sFinding]:
        out: List[K8sFinding] = []
        name = self._resource_name(doc)
        role_ref = doc.get("roleRef", {}) or {}
        if role_ref.get("name") == "cluster-admin":
            subjects = doc.get("subjects", []) or []
            non_system = [
                s for s in subjects
                if not str(s.get("name", "")).startswith("system:")
            ]
            if non_system:
                out.append(K8sFinding(
                    rule_id="cluster_admin_binding", severity="critical",
                    description=(
                        f"{kind} '{name}' binds cluster-admin to non-system subject(s): "
                        + ", ".join(s.get("name", "?") for s in non_system)
                    ),
                    resource_kind=kind, resource_name=name, document_index=doc_index,
                    path="roleRef",
                ))
        return out
