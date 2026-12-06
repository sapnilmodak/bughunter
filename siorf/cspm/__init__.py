"""
CSPM (Cloud Security Posture Management) - Terraform (.tf / .tf.json),
CloudFormation (JSON/YAML), and Helm chart misconfiguration scanning.

Three scan modes, one per IaC format, each parsing resource definitions
into a normalized (resource_type, resource_name, config) shape and running
the same rule set (public exposure, IAM over-permission, encryption,
logging gaps) over all of them.
"""

from siorf.cspm.engine import CSPMEngine

__all__ = ["CSPMEngine"]
