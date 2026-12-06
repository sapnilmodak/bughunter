"""Hand-written documents in the exact shape of the providers' own read APIs (GetAccountAuthorizationDetails, `kubectl get -o json`,
/etc files). They are test inputs, not production data."""
A = "111122223333"
EXT = "999988887777"


def arn(kind, name, acct=A, path=""):
    return f"arn:aws:iam::{acct}:{kind}{path}/{name}"


def pol(name, statements, managed_aws=False):
    acct = "aws" if managed_aws else A
    return {"PolicyName": name, "PolicyId": name, "Arn": f"arn:aws:iam::{acct}:policy/{name}", "AttachmentCount": 1, "IsAttachable": True,
            "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": {"Version": "2012-10-17", "Statement": statements}}]}


def attached(name, managed_aws=False):
    return {"PolicyName": name, "PolicyArn": f"arn:aws:iam::{'aws' if managed_aws else A}:policy/{name}"}


ADMIN = [{"Effect": "Allow", "Action": "*", "Resource": "*"}]


def trust(principal, cond=None, action="sts:AssumeRole"):
    st = {"Effect": "Allow", "Principal": principal, "Action": action}
    if cond:
        st["Condition"] = cond
    return {"Version": "2012-10-17", "Statement": [st]}


def aws_doc():
    return {
        "UserDetailList": [
            {"UserName": "alice", "UserId": "U1", "Arn": arn("user", "alice"), "Path": "/", "GroupList": ["Developers"], "AttachedManagedPolicies": [], "UserPolicyList": []},
            {"UserName": "bob", "UserId": "U2", "Arn": arn("user", "bob"), "Path": "/", "GroupList": [], "AttachedManagedPolicies": [attached("AdministratorAccess", True)], "UserPolicyList": []},
            {"UserName": "carol", "UserId": "U3", "Arn": arn("user", "carol"), "Path": "/", "GroupList": [], "AttachedManagedPolicies": [attached("PolicyWriter")], "UserPolicyList": []},
            {"UserName": "dave", "UserId": "U4", "Arn": arn("user", "dave"), "Path": "/", "GroupList": [], "AttachedManagedPolicies": [attached("IamEverything")],
             "PermissionsBoundary": {"PermissionsBoundaryArn": f"arn:aws:iam::{A}:policy/BoundaryS3"}, "UserPolicyList": []},
            {"UserName": "eve", "UserId": "U5", "Arn": arn("user", "eve"), "Path": "/", "GroupList": [], "AttachedManagedPolicies": [],
             "UserPolicyList": [{"PolicyName": "allow-all-but-delete", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
                 {"Effect": "Allow", "Action": "*", "Resource": "*"}, {"Effect": "Deny", "Action": "iam:DeleteUser", "Resource": "*"}]}}]},
            {"UserName": "frank", "UserId": "U6", "Arn": arn("user", "frank"), "Path": "/", "GroupList": [], "AttachedManagedPolicies": [],
             "UserPolicyList": [{"PolicyName": "s3-from-office", "PolicyDocument": {"Version": "2012-10-17", "Statement": [
                 {"Effect": "Allow", "Action": "s3:*", "Resource": "*", "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}}]}}]},
            {"UserName": "gina", "UserId": "U7", "Arn": arn("user", "gina"), "Path": "/", "GroupList": [], "AttachedManagedPolicies": [attached("PassAndRun")], "UserPolicyList": []},
        ],
        "GroupDetailList": [
            {"GroupName": "Developers", "GroupId": "G1", "Arn": arn("group", "Developers"), "Path": "/", "AttachedManagedPolicies": [attached("DevPolicy")], "GroupPolicyList": []},
        ],
        "RoleDetailList": [
            {"RoleName": "DeployRole", "RoleId": "R1", "Arn": arn("role", "DeployRole"), "Path": "/", "AssumeRolePolicyDocument": trust({"AWS": f"arn:aws:iam::{A}:root"}),
             "AttachedManagedPolicies": [attached("AdministratorAccess", True)], "RolePolicyList": [], "RoleLastUsed": {"LastUsedDate": "2020-01-01T00:00:00Z"}},
            {"RoleName": "AuditRole", "RoleId": "R2", "Arn": arn("role", "AuditRole"), "Path": "/",
             "AssumeRolePolicyDocument": trust({"AWS": arn("user", "bob")}, {"Bool": {"aws:MultiFactorAuthPresent": "true"}}), "AttachedManagedPolicies": [attached("AdministratorAccess", True)], "RolePolicyList": []},
            {"RoleName": "PartnerRole", "RoleId": "R3", "Arn": arn("role", "PartnerRole"), "Path": "/", "AssumeRolePolicyDocument": trust({"AWS": f"arn:aws:iam::{EXT}:root"}), "AttachedManagedPolicies": [], "RolePolicyList": []},
            {"RoleName": "PublicRole", "RoleId": "R4", "Arn": arn("role", "PublicRole"), "Path": "/", "AssumeRolePolicyDocument": trust("*"), "AttachedManagedPolicies": [], "RolePolicyList": []},
            {"RoleName": "Ec2AdminRole", "RoleId": "R5", "Arn": arn("role", "Ec2AdminRole"), "Path": "/", "AssumeRolePolicyDocument": trust({"Service": "ec2.amazonaws.com"}),
             "AttachedManagedPolicies": [attached("AdministratorAccess", True)], "RolePolicyList": []},
        ],
        "Policies": [
            pol("AdministratorAccess", ADMIN, True),
            pol("DevPolicy", [{"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"}, {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": arn("role", "DeployRole")}]),
            pol("PolicyWriter", [{"Effect": "Allow", "Action": ["iam:AttachUserPolicy", "iam:ListPolicies"], "Resource": "*"}]),
            pol("IamEverything", [{"Effect": "Allow", "Action": "iam:*", "Resource": "*"}, {"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]),
            pol("BoundaryS3", [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]),
            pol("PassAndRun", [{"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}]),
        ],
    }


# ------------------------------------------------------------------------------------------------ Kubernetes
def k8s_doc():
    def meta(name, ns=None, labels=None):
        m = {"name": name}
        if ns:
            m["namespace"] = ns
        if labels:
            m["labels"] = labels
        return m
    return {"kind": "List", "items": [
        {"kind": "ServiceAccount", "metadata": meta("web", "app")}, {"kind": "ServiceAccount", "metadata": meta("worker", "app")}, {"kind": "ServiceAccount", "metadata": meta("ops", "app")},
        {"kind": "ServiceAccount", "metadata": meta("default", "app")},
        {"kind": "Role", "metadata": meta("reader", "app"), "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get", "list"]}]},
        {"kind": "ClusterRole", "metadata": meta("cluster-admin"), "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]},
        {"kind": "ClusterRole", "metadata": meta("pod-creator"), "rules": [{"apiGroups": [""], "resources": ["pods"], "verbs": ["create"]}]},
        {"kind": "ClusterRole", "metadata": meta("secret-reader"), "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get", "list"]}]},
        {"kind": "ClusterRole", "metadata": meta("agg-part", labels={"rbac/aggregate-to-agg": "true"}), "rules": [{"apiGroups": [""], "resources": ["secrets"], "verbs": ["get"]}]},
        {"kind": "ClusterRole", "metadata": meta("agg"), "aggregationRule": {"clusterRoleSelectors": [{"matchLabels": {"rbac/aggregate-to-agg": "true"}}]}, "rules": []},
        {"kind": "ClusterRole", "metadata": meta("named-cm"), "rules": [{"apiGroups": [""], "resources": ["configmaps"], "verbs": ["get"], "resourceNames": ["app-config"]}]},
        {"kind": "RoleBinding", "metadata": meta("web-reader", "app"), "roleRef": {"kind": "Role", "name": "reader"}, "subjects": [{"kind": "ServiceAccount", "name": "web", "namespace": "app"}]},
        {"kind": "RoleBinding", "metadata": meta("worker-cm", "app"), "roleRef": {"kind": "ClusterRole", "name": "named-cm"}, "subjects": [{"kind": "ServiceAccount", "name": "worker", "namespace": "app"}]},
        {"kind": "ClusterRoleBinding", "metadata": meta("worker-pods"), "roleRef": {"kind": "ClusterRole", "name": "pod-creator"}, "subjects": [{"kind": "ServiceAccount", "name": "worker", "namespace": "app"}]},
        {"kind": "ClusterRoleBinding", "metadata": meta("ops-admin"), "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"}, "subjects": [{"kind": "ServiceAccount", "name": "ops", "namespace": "app"}]},
        {"kind": "ClusterRoleBinding", "metadata": meta("default-pods"), "roleRef": {"kind": "ClusterRole", "name": "pod-creator"}, "subjects": [{"kind": "ServiceAccount", "name": "default", "namespace": "app"}]},
        {"kind": "ClusterRoleBinding", "metadata": meta("auth-secrets"), "roleRef": {"kind": "ClusterRole", "name": "secret-reader"}, "subjects": [{"kind": "Group", "name": "system:authenticated"}]},
        {"kind": "Deployment", "metadata": meta("frontend", "app"), "spec": {"template": {"spec": {"serviceAccountName": "web", "containers": [{"name": "c"}]}}}},
        {"kind": "Pod", "metadata": meta("priv", "app"), "spec": {"serviceAccountName": "ops", "containers": [{"name": "c", "securityContext": {"privileged": True}}]}},
    ]}


# ------------------------------------------------------------------------------------------------ Linux
LINUX = {
    "host": "web01",
    "passwd": "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/bash\n"
              "svc-deploy:x:998:998::/srv:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nlegacy:$6$abcdef$hashhashhash:1002:1002::/home/legacy:/bin/bash\nnobody:x:65534:65534::/:/usr/sbin/nologin\n",
    "group": "root:x:0:\nsudo:x:27:alice\ndevs:x:2000:bob,alice\n",
    "sudoers": ["Defaults env_reset\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL:ALL) ALL\nsvc-deploy ALL=(ALL) NOPASSWD: ALL\nbob ALL=(root) /usr/bin/systemctl restart app\nweird ALL=(ALL) !ALL, junk$$\n"],
    "services": [{"unit": "deploy.service", "user": "svc-deploy"}],
}
