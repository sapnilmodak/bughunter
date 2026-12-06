"""
CSPM Rules - misconfiguration checks over normalized (resource_type,
resource_name, config_dict) triples, applicable uniformly to Terraform
resources, CloudFormation resources, and Helm-rendered K8s manifests.

Four categories: public_exposure, iam_overpermission, encryption, logging.
Every rule is a best-effort static check on literal configuration values -
values driven by variables/interpolation the parsers couldn't resolve are
simply absent from config_dict and the corresponding check is skipped
(no false "safe" claim, no false "vulnerable" claim - just no finding).
"""

import json
from typing import Any, Dict, List, Optional

from siorf.cspm.models import CSPMFinding


def _get(config: Dict[str, Any], *keys: str, default=None):
    """Case-insensitive-ish nested lookup trying each key in order (Terraform
    snake_case vs CloudFormation PascalCase vs Helm camelCase all differ)."""
    for key in keys:
        if key in config:
            return config[key]
    return default


def _is_open_cidr(cidr: Any) -> bool:
    return isinstance(cidr, str) and cidr.strip() in ("0.0.0.0/0", "::/0")


def _cidrs_in(value: Any) -> List[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def check_resource(
    resource_type: str, resource_name: str, config: Dict[str, Any], file: str,
) -> List[CSPMFinding]:
    findings: List[CSPMFinding] = []
    rt = resource_type.lower()

    findings.extend(_check_public_exposure(rt, resource_type, resource_name, config, file))
    findings.extend(_check_iam_overpermission(rt, resource_type, resource_name, config, file))
    findings.extend(_check_encryption(rt, resource_type, resource_name, config, file))
    findings.extend(_check_logging(rt, resource_type, resource_name, config, file))

    return findings


# --- Public exposure ---------------------------------------------------------

def _check_public_exposure(rt, resource_type, name, config, file) -> List[CSPMFinding]:
    out: List[CSPMFinding] = []

    if "s3_bucket" in rt or rt == "aws::s3::bucket":
        acl = _get(config, "acl", "AccessControl")
        acl_normalized = acl.lower().replace("-", "") if isinstance(acl, str) else None
        if acl_normalized in ("publicread", "publicreadwrite"):
            out.append(CSPMFinding(
                rule_id="s3_public_acl", category="public_exposure", severity="critical",
                description=f"S3 bucket '{name}' has a public ACL ('{acl}') - contents are "
                            "readable (or writable) by anyone on the internet.",
                file=file, resource_type=resource_type, resource_name=name, path="acl",
            ))
        block_public = _get(config, "block_public_acls")
        pab = _get(config, "public_access_block_configuration", "PublicAccessBlockConfiguration")
        if block_public is False or (isinstance(pab, dict) and pab.get("BlockPublicAcls") is False):
            out.append(CSPMFinding(
                rule_id="s3_public_access_block_disabled", category="public_exposure",
                severity="high",
                description=f"S3 bucket '{name}' explicitly disables the public-access block, "
                             "allowing the bucket to be made public via ACL/policy.",
                file=file, resource_type=resource_type, resource_name=name,
            ))

    if "security_group" in rt or rt in ("aws::ec2::securitygroup",):
        for ingress in _iter_rules(config, "ingress", "SecurityGroupIngress"):
            cidrs = _cidrs_in(_get(ingress, "cidr_blocks", "CidrIp", "CidrIpv6")) or (
                [ingress.get("CidrIp")] if ingress.get("CidrIp") else []
            )
            if any(_is_open_cidr(c) for c in cidrs):
                from_port = _get(ingress, "from_port", "FromPort", default="?")
                to_port = _get(ingress, "to_port", "ToPort", default="?")
                out.append(CSPMFinding(
                    rule_id="security_group_open_ingress", category="public_exposure",
                    severity="critical",
                    description=(
                        f"Security group '{name}' allows inbound traffic from 0.0.0.0/0 on "
                        f"port(s) {from_port}-{to_port} - open to the entire internet."
                    ),
                    file=file, resource_type=resource_type, resource_name=name, path="ingress",
                ))

    if "db_instance" in rt or rt == "aws::rds::dbinstance":
        publicly_accessible = _get(config, "publicly_accessible", "PubliclyAccessible")
        if publicly_accessible is True:
            out.append(CSPMFinding(
                rule_id="rds_publicly_accessible", category="public_exposure", severity="critical",
                description=f"RDS instance '{name}' is publicly accessible from the internet.",
                file=file, resource_type=resource_type, resource_name=name,
                path="publicly_accessible",
            ))

    if "instance" in rt and "db_instance" not in rt and rt not in (
        "aws::rds::dbinstance", "aws::ec2::securitygroup",
    ):
        assoc_public_ip = _get(config, "associate_public_ip_address")
        if assoc_public_ip is True:
            out.append(CSPMFinding(
                rule_id="ec2_public_ip_assigned", category="public_exposure", severity="medium",
                description=f"Instance '{name}' automatically receives a public IP address.",
                file=file, resource_type=resource_type, resource_name=name,
            ))

    return out


def _iter_rules(config: Dict[str, Any], *keys: str) -> List[Dict[str, Any]]:
    value = _get(config, *keys)
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    return []


# --- IAM over-permission ------------------------------------------------------

def _as_policy_dict(value: Any) -> Optional[Dict[str, Any]]:
    """
    Terraform's `policy`/`assume_role_policy` fields are conventionally a
    JSON string (jsonencode({...}) or a literal JSON blob), not a native
    HCL nested block - terraform_parser.py's regex-based value parser can
    only ever capture that as a Python str (it doesn't evaluate function
    calls like jsonencode()), so without this JSON-decode step the entire
    IAM over-permission rule family would never fire for native .tf
    resources - a silent, total coverage gap for the most common IaC
    format. CloudFormation's PolicyDocument is already a native dict once
    parsed from JSON/YAML, so this is a no-op passthrough for that case.
    """
    if isinstance(value, dict):
        return value
    if isinstance(value, str):
        try:
            parsed = json.loads(value)
        except (json.JSONDecodeError, ValueError):
            return None
        return parsed if isinstance(parsed, dict) else None
    return None


def _policy_documents(config: Dict[str, Any]) -> List[Dict[str, Any]]:
    docs: List[Dict[str, Any]] = []

    inline = _as_policy_dict(_get(config, "policy", "assume_role_policy"))
    if inline is not None:
        docs.append(inline)

    top_level_policy_doc = _as_policy_dict(config.get("PolicyDocument"))
    if top_level_policy_doc is not None:
        docs.append(top_level_policy_doc)

    policies = _get(config, "Policies")
    if isinstance(policies, list):
        for p in policies:
            if not isinstance(p, dict):
                continue
            policy_doc = _as_policy_dict(p.get("PolicyDocument"))
            if policy_doc is not None:
                docs.append(policy_doc)

    return docs


def _check_iam_overpermission(rt, resource_type, name, config, file) -> List[CSPMFinding]:
    out: List[CSPMFinding] = []
    if "iam" not in rt:
        return out

    for doc in _policy_documents(config):
        statements = doc.get("Statement", doc.get("statement", []))
        if isinstance(statements, dict):
            statements = [statements]
        if not isinstance(statements, list):
            continue
        for stmt in statements:
            if not isinstance(stmt, dict):
                continue
            effect = stmt.get("Effect", stmt.get("effect", "Allow"))
            if str(effect).lower() != "allow":
                continue
            actions = stmt.get("Action", stmt.get("action", []))
            resources = stmt.get("Resource", stmt.get("resource", []))
            actions_list = actions if isinstance(actions, list) else [actions]
            resources_list = resources if isinstance(resources, list) else [resources]
            has_wildcard_action = any(a == "*" for a in actions_list)
            has_wildcard_resource = any(r == "*" for r in resources_list)
            if has_wildcard_action and has_wildcard_resource:
                out.append(CSPMFinding(
                    rule_id="iam_wildcard_policy", category="iam_overpermission",
                    severity="critical",
                    description=(
                        f"IAM policy on '{name}' grants Action:'*' on Resource:'*' - "
                        "full administrative access to the AWS account."
                    ),
                    file=file, resource_type=resource_type, resource_name=name,
                    path="policy.Statement",
                ))
            elif has_wildcard_action:
                out.append(CSPMFinding(
                    rule_id="iam_wildcard_action", category="iam_overpermission", severity="high",
                    description=f"IAM policy on '{name}' grants Action:'*' (all actions) on a "
                                "scoped resource - still broad, unbounded permission grant.",
                    file=file, resource_type=resource_type, resource_name=name,
                    path="policy.Statement",
                ))
            elif has_wildcard_resource:
                out.append(CSPMFinding(
                    rule_id="iam_wildcard_resource", category="iam_overpermission",
                    severity="medium",
                    description=f"IAM policy on '{name}' applies specific actions to "
                                "Resource:'*' (every resource in the account).",
                    file=file, resource_type=resource_type, resource_name=name,
                    path="policy.Statement",
                ))

    return out


# --- Encryption ----------------------------------------------------------------

def _check_encryption(rt, resource_type, name, config, file) -> List[CSPMFinding]:
    out: List[CSPMFinding] = []

    if "s3_bucket" in rt or rt == "aws::s3::bucket":
        sse = _get(config, "server_side_encryption_configuration", "BucketEncryption")
        if sse is None:
            out.append(CSPMFinding(
                rule_id="s3_encryption_not_configured", category="encryption", severity="medium",
                description=f"S3 bucket '{name}' has no server-side encryption configuration.",
                file=file, resource_type=resource_type, resource_name=name,
            ))

    if "db_instance" in rt or rt == "aws::rds::dbinstance":
        storage_encrypted = _get(config, "storage_encrypted", "StorageEncrypted")
        if storage_encrypted is False:
            out.append(CSPMFinding(
                rule_id="rds_storage_not_encrypted", category="encryption", severity="high",
                description=f"RDS instance '{name}' explicitly disables storage encryption.",
                file=file, resource_type=resource_type, resource_name=name,
                path="storage_encrypted",
            ))
        elif storage_encrypted is None:
            out.append(CSPMFinding(
                rule_id="rds_storage_encryption_not_set", category="encryption", severity="low",
                description=f"RDS instance '{name}' does not set storage_encrypted - defaults "
                             "to unencrypted on most engines.",
                file=file, resource_type=resource_type, resource_name=name,
            ))

    if "ebs_volume" in rt or rt == "aws::ec2::volume":
        encrypted = _get(config, "encrypted", "Encrypted")
        if encrypted is False:
            out.append(CSPMFinding(
                rule_id="ebs_volume_not_encrypted", category="encryption", severity="high",
                description=f"EBS volume '{name}' explicitly disables encryption.",
                file=file, resource_type=resource_type, resource_name=name, path="encrypted",
            ))

    return out


# --- Logging / monitoring -------------------------------------------------------

def _check_logging(rt, resource_type, name, config, file) -> List[CSPMFinding]:
    out: List[CSPMFinding] = []

    if rt == "aws_cloudtrail" or rt == "aws::cloudtrail::trail":
        enable_logging = _get(config, "enable_logging", "IsLogging", default=True)
        if enable_logging is False:
            out.append(CSPMFinding(
                rule_id="cloudtrail_logging_disabled", category="logging", severity="high",
                description=f"CloudTrail trail '{name}' has logging explicitly disabled.",
                file=file, resource_type=resource_type, resource_name=name,
            ))
        log_validation = _get(config, "enable_log_file_validation", "EnableLogFileValidation")
        if log_validation is False:
            out.append(CSPMFinding(
                rule_id="cloudtrail_validation_disabled", category="logging", severity="medium",
                description=f"CloudTrail trail '{name}' disables log file integrity validation.",
                file=file, resource_type=resource_type, resource_name=name,
            ))

    # Note: VPC flow-log absence is a cross-resource check (whether any
    # aws_flow_log resource elsewhere in the template references this VPC)
    # - out of scope for a single-resource rule function since it needs
    # whole-template context; not implemented in v1.

    if "s3_bucket" in rt or rt == "aws::s3::bucket":
        logging_cfg = _get(config, "logging", "LoggingConfiguration")
        if logging_cfg is None:
            out.append(CSPMFinding(
                rule_id="s3_access_logging_not_configured", category="logging", severity="low",
                description=f"S3 bucket '{name}' has no access logging configuration.",
                file=file, resource_type=resource_type, resource_name=name,
            ))

    return out
