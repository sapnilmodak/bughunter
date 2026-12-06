"""
Deep tests for siorf/container/k8s_linter.py - one violating and one
compliant manifest per real implemented rule, exercising both Pod and
Deployment-nested container specs (plus CronJob's extra nesting level),
and the Role/RoleBinding RBAC-over-permission rules.
"""

import pytest

from siorf.container.k8s_linter import K8sLinter


def _lint(yaml_text):
    return K8sLinter().lint(yaml_text)


def _rule_ids(findings):
    return {f.rule_id for f in findings}


def _by_rule(findings, rule_id):
    return [f for f in findings if f.rule_id == rule_id]


_COMPLIANT_POD = """
apiVersion: v1
kind: Pod
metadata:
  name: good-pod
spec:
  automountServiceAccountToken: false
  containers:
    - name: app
      image: myregistry.example.com/app:1.2.3
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
      resources:
        limits:
          cpu: "500m"
          memory: "256Mi"
        requests:
          cpu: "100m"
          memory: "128Mi"
"""


# --- host_network / host_pid / host_ipc --------------------------------------

def test_host_network_fires_for_pod():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  hostNetwork: true
  containers:
    - name: app
      image: nginx:1.25
"""
    findings = _lint(yaml_text)
    hits = _by_rule(findings, "host_network")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert hits[0].resource_kind == "Pod"
    assert hits[0].resource_name == "p1"


def test_host_network_absent_does_not_fire():
    findings = _lint(_COMPLIANT_POD)
    assert "host_network" not in _rule_ids(findings)


def test_host_pid_fires_and_host_ipc_fires():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  hostPID: true
  hostIPC: true
  containers:
    - name: app
      image: nginx:1.25
"""
    findings = _lint(yaml_text)
    assert "host_pid" in _rule_ids(findings)
    assert "host_ipc" in _rule_ids(findings)
    pid_hit = _by_rule(findings, "host_pid")[0]
    ipc_hit = _by_rule(findings, "host_ipc")[0]
    assert pid_hit.severity == "high"
    assert ipc_hit.severity == "medium"


def test_host_pid_and_host_ipc_absent_do_not_fire():
    findings = _lint(_COMPLIANT_POD)
    assert "host_pid" not in _rule_ids(findings)
    assert "host_ipc" not in _rule_ids(findings)


# --- automountServiceAccountToken --------------------------------------------

def test_service_account_token_automount_fires_when_not_explicitly_false():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:1.25
"""
    findings = _lint(yaml_text)
    hits = _by_rule(findings, "service_account_token_automount")
    assert len(hits) == 1
    assert hits[0].severity == "low"


def test_service_account_token_automount_does_not_fire_when_explicitly_false():
    findings = _lint(_COMPLIANT_POD)
    assert "service_account_token_automount" not in _rule_ids(findings)


# --- sensitive_hostpath_mount --------------------------------------------------

def test_sensitive_hostpath_mount_fires_for_docker_socket():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:1.25
  volumes:
    - name: docker-sock
      hostPath:
        path: /var/run/docker.sock
"""
    findings = _lint(yaml_text)
    hits = _by_rule(findings, "sensitive_hostpath_mount")
    assert len(hits) == 1
    assert hits[0].severity == "critical"
    assert "docker.sock" in hits[0].description


def test_hostpath_mount_of_non_sensitive_path_does_not_fire():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:1.25
  volumes:
    - name: data
      hostPath:
        path: /data/myapp
"""
    findings = _lint(yaml_text)
    assert "sensitive_hostpath_mount" not in _rule_ids(findings)


# --- privileged_container ------------------------------------------------------

def test_privileged_container_fires():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        privileged: true
"""
    findings = _lint(yaml_text)
    hits = _by_rule(findings, "privileged_container")
    assert len(hits) == 1
    assert hits[0].severity == "critical"
    assert hits[0].path == "spec.containers[0].securityContext.privileged"


def test_privileged_container_absent_does_not_fire():
    findings = _lint(_COMPLIANT_POD)
    assert "privileged_container" not in _rule_ids(findings)


# --- run_as_root_uid / run_as_non_root_not_set ---------------------------------

def test_run_as_root_uid_fires_for_uid_zero():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        runAsUser: 0
"""
    findings = _lint(yaml_text)
    assert "run_as_root_uid" in _rule_ids(findings)


def test_run_as_root_uid_does_not_fire_for_nonzero_uid():
    findings = _lint(_COMPLIANT_POD)
    assert "run_as_root_uid" not in _rule_ids(findings)


def test_run_as_non_root_not_set_fires_when_absent():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:1.25
"""
    findings = _lint(yaml_text)
    assert "run_as_non_root_not_set" in _rule_ids(findings)


def test_run_as_non_root_not_set_does_not_fire_when_true():
    findings = _lint(_COMPLIANT_POD)
    assert "run_as_non_root_not_set" not in _rule_ids(findings)


def test_pod_level_security_context_is_inherited_by_container():
    """
    Pod-level securityContext fields apply to every container unless the
    container overrides them - a pod-level runAsNonRoot: true must suppress
    the per-container finding.
    """
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  securityContext:
    runAsNonRoot: true
    runAsUser: 1000
  containers:
    - name: app
      image: nginx:1.25
"""
    findings = _lint(yaml_text)
    assert "run_as_non_root_not_set" not in _rule_ids(findings)
    assert "run_as_root_uid" not in _rule_ids(findings)


def test_container_level_overrides_pod_level_security_context():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  securityContext:
    runAsNonRoot: true
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        runAsUser: 0
"""
    findings = _lint(yaml_text)
    # container overrides with runAsUser: 0 -> root uid finding fires despite
    # pod-level runAsNonRoot: true (container doesn't set runAsNonRoot itself,
    # but the merge takes pod-level runAsNonRoot: true, so that check passes)
    assert "run_as_root_uid" in _rule_ids(findings)
    assert "run_as_non_root_not_set" not in _rule_ids(findings)


# --- allowPrivilegeEscalation / readOnlyRootFilesystem (container-only) -------

def test_privilege_escalation_not_disabled_fires_when_absent():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:1.25
"""
    findings = _lint(yaml_text)
    assert "privilege_escalation_not_disabled" in _rule_ids(findings)


def test_privilege_escalation_not_disabled_absent_when_explicitly_false():
    findings = _lint(_COMPLIANT_POD)
    assert "privilege_escalation_not_disabled" not in _rule_ids(findings)


def test_allow_privilege_escalation_pod_level_setting_has_no_effect():
    """
    allowPrivilegeEscalation and readOnlyRootFilesystem have no pod-level
    equivalent in the real Kubernetes API - a pod-level securityContext
    setting is a no-op there, so the linter must not honor it either.
    The finding should still fire since no container sets the field.
    """
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  securityContext:
    allowPrivilegeEscalation: false
  containers:
    - name: app
      image: nginx:1.25
"""
    findings = _lint(yaml_text)
    assert "privilege_escalation_not_disabled" in _rule_ids(findings)


def test_writable_root_filesystem_fires_when_absent():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:1.25
"""
    findings = _lint(yaml_text)
    assert "writable_root_filesystem" in _rule_ids(findings)


def test_writable_root_filesystem_absent_when_explicitly_true():
    findings = _lint(_COMPLIANT_POD)
    assert "writable_root_filesystem" not in _rule_ids(findings)


# --- dangerous_capability_added -------------------------------------------------

def test_dangerous_capability_added_fires_for_sys_admin():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        capabilities:
          add: ["SYS_ADMIN"]
"""
    findings = _lint(yaml_text)
    hits = _by_rule(findings, "dangerous_capability_added")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert "SYS_ADMIN" in hits[0].description


def test_dangerous_capability_added_does_not_fire_for_safe_capability():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:1.25
      securityContext:
        capabilities:
          add: ["NET_BIND_SERVICE"]
"""
    findings = _lint(yaml_text)
    assert "dangerous_capability_added" not in _rule_ids(findings)


# --- missing_resource_limits / missing_resource_requests -----------------------

def test_missing_resource_limits_and_requests_fire_when_absent():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:1.25
"""
    findings = _lint(yaml_text)
    assert "missing_resource_limits" in _rule_ids(findings)
    assert "missing_resource_requests" in _rule_ids(findings)


def test_missing_resource_limits_and_requests_absent_when_set():
    findings = _lint(_COMPLIANT_POD)
    assert "missing_resource_limits" not in _rule_ids(findings)
    assert "missing_resource_requests" not in _rule_ids(findings)


# --- unpinned_image_tag ----------------------------------------------------------

def test_unpinned_image_tag_fires_for_latest():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx:latest
"""
    findings = _lint(yaml_text)
    assert "unpinned_image_tag" in _rule_ids(findings)


def test_unpinned_image_tag_fires_for_no_tag():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  containers:
    - name: app
      image: nginx
"""
    findings = _lint(yaml_text)
    assert "unpinned_image_tag" in _rule_ids(findings)


def test_unpinned_image_tag_does_not_fire_for_pinned_tag():
    findings = _lint(_COMPLIANT_POD)
    assert "unpinned_image_tag" not in _rule_ids(findings)


# --- Deployment nesting (spec.template.spec) -------------------------------------

def test_deployment_privileged_container_detected_via_template_nesting():
    yaml_text = """
kind: Deployment
metadata:
  name: dep1
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:1.25
          securityContext:
            privileged: true
"""
    findings = _lint(yaml_text)
    hits = _by_rule(findings, "privileged_container")
    assert len(hits) == 1
    assert hits[0].resource_kind == "Deployment"
    assert hits[0].resource_name == "dep1"


def test_deployment_compliant_template_produces_no_security_findings():
    yaml_text = """
kind: Deployment
metadata:
  name: dep1
spec:
  template:
    spec:
      automountServiceAccountToken: false
      containers:
        - name: app
          image: myregistry.example.com/app:1.2.3
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
          resources:
            limits: {cpu: "500m"}
            requests: {cpu: "100m"}
"""
    findings = _lint(yaml_text)
    assert findings == []


# --- CronJob's extra nesting level (spec.jobTemplate.spec.template.spec) --------

def test_cronjob_privileged_container_detected_via_jobtemplate_nesting():
    yaml_text = """
kind: CronJob
metadata:
  name: cj1
spec:
  schedule: "*/5 * * * *"
  jobTemplate:
    spec:
      template:
        spec:
          containers:
            - name: app
              image: nginx:1.25
              securityContext:
                privileged: true
"""
    findings = _lint(yaml_text)
    hits = _by_rule(findings, "privileged_container")
    assert len(hits) == 1
    assert hits[0].resource_kind == "CronJob"
    assert hits[0].resource_name == "cj1"


def test_cronjob_compliant_produces_no_security_findings():
    yaml_text = """
kind: CronJob
metadata:
  name: cj1
spec:
  schedule: "*/5 * * * *"
  jobTemplate:
    spec:
      template:
        spec:
          automountServiceAccountToken: false
          containers:
            - name: app
              image: myregistry.example.com/app:1.2.3
              securityContext:
                runAsNonRoot: true
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
              resources:
                limits: {cpu: "500m"}
                requests: {cpu: "100m"}
"""
    findings = _lint(yaml_text)
    assert findings == []


# --- initContainers are linted too ------------------------------------------------

def test_init_container_privileged_is_detected():
    yaml_text = """
kind: Pod
metadata:
  name: p1
spec:
  initContainers:
    - name: init
      image: busybox:1.36
      securityContext:
        privileged: true
  containers:
    - name: app
      image: nginx:1.25
"""
    findings = _lint(yaml_text)
    hits = _by_rule(findings, "privileged_container")
    assert len(hits) == 1
    assert "spec.initContainers[0]" in hits[0].path


# --- Role / ClusterRole wildcard permission rules ---------------------------------

def test_wildcard_role_permission_fires_for_all_verbs_all_resources():
    yaml_text = """
kind: Role
metadata:
  name: r1
rules:
  - apiGroups: [""]
    resources: ["*"]
    verbs: ["*"]
"""
    findings = _lint(yaml_text)
    hits = _by_rule(findings, "wildcard_role_permission")
    assert len(hits) == 1
    assert hits[0].severity == "critical"
    assert hits[0].resource_kind == "Role"


def test_scoped_role_permission_does_not_fire_wildcard_rule():
    yaml_text = """
kind: Role
metadata:
  name: r1
rules:
  - apiGroups: [""]
    resources: ["pods"]
    verbs: ["get", "list"]
"""
    findings = _lint(yaml_text)
    assert "wildcard_role_permission" not in _rule_ids(findings)
    assert "wildcard_api_group_permission" not in _rule_ids(findings)


def test_wildcard_api_group_permission_fires_for_clusterrole():
    yaml_text = """
kind: ClusterRole
metadata:
  name: cr1
rules:
  - apiGroups: ["*"]
    resources: ["deployments"]
    verbs: ["*"]
"""
    findings = _lint(yaml_text)
    hits = _by_rule(findings, "wildcard_api_group_permission")
    assert len(hits) == 1
    assert hits[0].severity == "high"
    assert hits[0].resource_kind == "ClusterRole"


def test_wildcard_api_group_alone_without_wildcard_verb_or_resource_does_not_fire():
    yaml_text = """
kind: ClusterRole
metadata:
  name: cr1
rules:
  - apiGroups: ["*"]
    resources: ["deployments"]
    verbs: ["get"]
"""
    findings = _lint(yaml_text)
    assert "wildcard_api_group_permission" not in _rule_ids(findings)


# --- RoleBinding / ClusterRoleBinding cluster-admin rule --------------------------

def test_cluster_admin_binding_fires_for_non_system_subject():
    yaml_text = """
kind: ClusterRoleBinding
metadata:
  name: crb1
roleRef:
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: ServiceAccount
    name: my-app-sa
    namespace: default
"""
    findings = _lint(yaml_text)
    hits = _by_rule(findings, "cluster_admin_binding")
    assert len(hits) == 1
    assert hits[0].severity == "critical"
    assert "my-app-sa" in hits[0].description


def test_cluster_admin_binding_does_not_fire_for_system_subject():
    yaml_text = """
kind: ClusterRoleBinding
metadata:
  name: crb1
roleRef:
  kind: ClusterRole
  name: cluster-admin
subjects:
  - kind: Group
    name: system:masters
"""
    findings = _lint(yaml_text)
    assert "cluster_admin_binding" not in _rule_ids(findings)


def test_non_cluster_admin_binding_does_not_fire():
    yaml_text = """
kind: RoleBinding
metadata:
  name: rb1
roleRef:
  kind: Role
  name: read-only
subjects:
  - kind: ServiceAccount
    name: my-app-sa
"""
    findings = _lint(yaml_text)
    assert "cluster_admin_binding" not in _rule_ids(findings)


# --- aggregate: zero-issue / multi-document -----------------------------------------

def test_fully_compliant_pod_produces_zero_findings():
    findings = _lint(_COMPLIANT_POD)
    assert findings == []


def test_multi_document_manifest_lints_each_document_independently():
    yaml_text = _COMPLIANT_POD + "\n---\n" + """
kind: Pod
metadata:
  name: bad-pod
spec:
  hostNetwork: true
  containers:
    - name: app
      image: nginx:latest
"""
    findings = _lint(yaml_text)
    assert _by_rule(findings, "host_network")[0].document_index == 1
    # first document (index 0) contributes no findings at all
    assert all(f.document_index == 1 for f in findings if f.rule_id == "host_network")


def test_unknown_kind_is_ignored_without_error():
    yaml_text = """
kind: ConfigMap
metadata:
  name: cm1
data:
  foo: bar
"""
    findings = _lint(yaml_text)
    assert findings == []


def test_count_documents_counts_non_empty_documents():
    yaml_text = _COMPLIANT_POD + "\n---\n" + _COMPLIANT_POD
    assert K8sLinter().count_documents(yaml_text) == 2


def test_count_documents_returns_zero_on_invalid_yaml():
    assert K8sLinter().count_documents("kind: [unclosed") == 0


def test_lint_raises_value_error_on_invalid_yaml():
    with pytest.raises(ValueError):
        _lint("kind: [unclosed")


def test_lint_returns_k8sfinding_dataclass_instances():
    from siorf.container.models import K8sFinding
    findings = _lint("""
kind: Pod
metadata:
  name: p1
spec:
  hostNetwork: true
  containers:
    - name: app
      image: nginx:1.25
""")
    assert all(isinstance(f, K8sFinding) for f in findings)
