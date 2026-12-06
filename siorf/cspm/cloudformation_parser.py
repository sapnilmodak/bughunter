"""
CloudFormation Parser - supports both JSON-format templates (parsed
directly with stdlib json, since CloudFormation JSON has no shorthand-tag
ambiguity) and YAML-format templates, via a strict yaml.SafeLoader subclass
that registers constructors for CloudFormation's intrinsic-function
shorthand tags (!Ref, !GetAtt, !Sub, !If, !Join, !Select, !FindInMap,
!Condition, !ImportValue, !Equals, !Not, !And, !Or, !Split, !Base64,
!Cidr, !GetAZs), normalizing each to the equivalent long-form dict shape
(e.g. `!Ref Foo` -> {"Ref": "Foo"}) so downstream rules see one uniform
shape regardless of source format.

Never uses yaml.load/yaml.Loader - only yaml.safe_load with this
SafeLoader subclass, consistent with the rest of this codebase's
untrusted-YAML-input posture.
"""

import json
from typing import Any, Dict, List, Tuple

import yaml

from siorf.utils.logger import Logger

logger = Logger.get_logger(__name__)

_LONG_FORM_NAME = {
    "Ref": "Ref",
    "Condition": "Condition",
}
_FN_TAGS = {
    "GetAtt", "Sub", "If", "Join", "Select", "FindInMap", "ImportValue",
    "Equals", "Not", "And", "Or", "Split", "Base64", "Cidr", "GetAZs",
}


class _CFNSafeLoader(yaml.SafeLoader):
    """A strict SafeLoader subclass - no arbitrary Python object construction,
    only the specific CloudFormation intrinsic-function tags below."""


def _make_scalar_constructor(tag_name: str):
    def constructor(loader: yaml.SafeLoader, node: yaml.Node):
        if tag_name == "GetAtt" and isinstance(node, yaml.ScalarNode):
            value = loader.construct_scalar(node)
            return {"Fn::GetAtt": value.split(".", 1)}
        if isinstance(node, yaml.ScalarNode):
            value = loader.construct_scalar(node)
        elif isinstance(node, yaml.SequenceNode):
            value = loader.construct_sequence(node)
        elif isinstance(node, yaml.MappingNode):
            value = loader.construct_mapping(node)
        else:
            value = None
        if tag_name == "Ref":
            return {"Ref": value}
        if tag_name == "Condition":
            return {"Condition": value}
        return {f"Fn::{tag_name}": value}
    return constructor


_CFNSafeLoader.add_constructor("!Ref", _make_scalar_constructor("Ref"))
_CFNSafeLoader.add_constructor("!Condition", _make_scalar_constructor("Condition"))
for _tag in _FN_TAGS:
    _CFNSafeLoader.add_constructor(f"!{_tag}", _make_scalar_constructor(_tag))


def parse_cloudformation_json(content: str, filename: str) -> Tuple[Dict[str, Any], bool]:
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, ValueError) as exc:
        logger.warning("Failed to parse %s as JSON: %s", filename, exc)
        return {}, False
    if not isinstance(data, dict) or "Resources" not in data:
        return {}, False
    return data, True


def parse_cloudformation_yaml(content: str, filename: str) -> Tuple[Dict[str, Any], bool]:
    try:
        data = yaml.load(content, Loader=_CFNSafeLoader)
    except yaml.YAMLError as exc:
        logger.warning("Failed to parse %s as CloudFormation YAML: %s", filename, exc)
        return {}, False
    if not isinstance(data, dict) or "Resources" not in data:
        return {}, False
    return data, True


def parse_cloudformation_file(filename: str, content: str) -> Tuple[Dict[str, Any], bool]:
    lower = filename.lower()
    if lower.endswith(".json"):
        return parse_cloudformation_json(content, filename)
    if lower.endswith((".yaml", ".yml")):
        return parse_cloudformation_yaml(content, filename)
    return {}, False


def extract_resources(template: Dict[str, Any]) -> List[Tuple[str, str, Dict[str, Any]]]:
    """Returns [(logical_id, resource_type, properties_dict), ...]."""
    out: List[Tuple[str, str, Dict[str, Any]]] = []
    for logical_id, definition in (template.get("Resources", {}) or {}).items():
        if not isinstance(definition, dict):
            continue
        resource_type = definition.get("Type", "")
        properties = definition.get("Properties", {}) or {}
        out.append((logical_id, resource_type, properties))
    return out
